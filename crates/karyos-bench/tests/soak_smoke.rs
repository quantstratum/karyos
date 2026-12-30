// SPDX-License-Identifier: Apache-2.0

//! Functional soak smoke tests and negative controls (karyos#1470).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

/// Serializes tests in this binary that sample or modify process-wide file descriptors.
///
/// A soak counts the descriptors of its whole process, so a file that another
/// test opens meanwhile changes the count (karyos#1541).
static PROCESS_FD_LOCK: Mutex<()> = Mutex::new(());

/// Waits for [`PROCESS_FD_LOCK`], also after a test that failed holding it.
fn hold_process_fds() -> MutexGuard<'static, ()> {
    PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

use karyos_bench::soak::monitor::{
    BASELINE_COUNTERS, CounterCell, CounterSnapshot, DiagnosticMonitor, FinalTotals,
    LOANS_OUTSTANDING, MAX_QUARANTINED_SLOTS, MIN_REQUIRED_SAMPLES, MonitorConfig, MonitorState,
    PhaseClock, SLOTS_QUARANTINED, SampleInput, StallCheckInput, Verdict, ZERO_COUNTERS,
    validate_final_totals,
};
use karyos_bench::soak::oracle::{
    HEADER_BYTES, INITIAL_DIGEST, Oracle, OracleFailure, fill_payload,
};
use karyos_bench::soak::record::{RecordWriter, json_string};
use karyos_bench::soak::resources::{ProcessResources, RequiredResourceMetrics, parse_proc_status};
use karyos_bench::soak::{
    SoakConfig, SoakMode, SoakOutcome, next_coherent_positions_epoch, parse_duration, run,
    wait_for_baseline_with, wait_for_positions_flush_with,
};
use karyos_driver::counters::{TYPE_EVENTS, TYPE_GAUGE, TYPE_POSITION, TYPE_TIMESTAMP};
use karyos_sys::counters::{
    CounterKeys, KIND_CLIENT, KIND_SUBSCRIBER, TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE,
    TYPE_TRACE_POINT, counters,
};

#[cfg(feature = "alloc-count")]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

struct TempDir(PathBuf);

impl TempDir {
    /// Takes the guard of [`hold_process_fds`]: a test that opens files holds
    /// the lock for as long as it has the directory.
    fn new(_held: &MutexGuard<'static, ()>, name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("karyos-soak-smoke-{name}-{}", std::process::id()));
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

/// Child entry point when this test binary is re-executed for Linux IPC soak.
#[cfg(target_os = "linux")]
#[test]
fn soak_ipc_child() {
    if let Some(Err(cause)) = karyos_bench::soak::ipc::child() {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "karyos-bench soak child: {cause}");
        std::process::exit(1);
    }
}

/// Time in which each smoke leg publishes.
///
/// Smoke asserts no message count: how many messages fit in the window depends
/// on the speed of the host, and #1470 applies no throughput threshold to
/// functional smoke tests. A floor of 100k messages failed on a contended
/// Linux host at 84,542 messages and on a hosted macOS runner at 52,333, both
/// with every message delivered intact (karyos#1537).
///
/// Nor does it assert how long the whole run took. A limit of 10 s failed
/// although the soak passed, because the record is flushed to disk at the end
/// and that takes seconds on a busy disk (karyos#1729). Only
/// [`SMOKE_HANG_GUARD`] ends a run, far above what a slow one takes.
const SMOKE_DELIVERY_DURATION: Duration = Duration::from_secs(7);

/// How long a smoke leg waits for its run before it fails as hung.
///
/// It is no measure of speed, although an extremely slow run would reach it
/// too: the publish window and the timeouts for the start, the drain and the end
/// are 77 s together, and a stall is given up after 5 s. The run cannot do this
/// itself, because some of its waits have no timeout, such as the join of the
/// thread that reads the child's output and the flush of the record.
const SMOKE_HANG_GUARD: Duration = Duration::from_secs(180);

/// Runs `cfg` on its own thread, and fails the test when no answer comes within
/// [`SMOKE_HANG_GUARD`]. The thread of a hung run is left behind: it ends with
/// the test process.
fn run_or_fail_as_hung(cfg: &SoakConfig) -> Result<SoakOutcome, String> {
    let (answer, answered) = mpsc::channel();
    let own = cfg.clone();
    let runner = std::thread::spawn(move || {
        let _ = answer.send(run(&own));
    });
    match answered.recv_timeout(SMOKE_HANG_GUARD) {
        Ok(result) => {
            runner.join().unwrap();
            result
        }
        Err(RecvTimeoutError::Timeout) => panic!(
            "the {} soak hangs: no answer after {SMOKE_HANG_GUARD:?}, more than all of its \
             timeouts together",
            cfg.mode.name()
        ),
        // The run panicked: its own message is the cause.
        Err(RecvTimeoutError::Disconnected) => match runner.join() {
            Err(cause) => std::panic::resume_unwind(cause),
            Ok(()) => panic!("the soak ended without an answer"),
        },
    }
}

/// Minimum estimated term rotations required by each smoke leg, so that terms
/// are reused. With the 64 KiB terms of the smoke legs this is 512 KiB of
/// messages in the whole window.
const SMOKE_MIN_TERM_ROTATIONS: u64 = 8;

#[test]
fn embedded_soak_smoke_verifies_delivery_drain_fragmentation_and_term_reuse() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "embedded");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, SMOKE_DELIVERY_DURATION);
    cfg.seed = 42;
    cfg.sample_interval = Duration::from_millis(500);
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.warmup = Some(Duration::from_millis(500));
    cfg.record_dir = Some(dir.0.clone());

    let outcome = run_or_fail_as_hung(&cfg).unwrap();
    assert_eq!(outcome.verdict, Verdict::Pass, "{}", outcome.verdict);
    assert!(
        outcome.term_rotations_estimate >= SMOKE_MIN_TERM_ROTATIONS,
        "expected at least 8 term rotations got {}",
        outcome.term_rotations_estimate
    );
    assert_eq!(outcome.received, outcome.accepted);
    assert_eq!(outcome.bytes_received, outcome.bytes_accepted);
    assert_eq!(outcome.subscriber_digest, outcome.publisher_digest);
    assert_ne!(outcome.publisher_digest, INITIAL_DIGEST);
    assert!(
        outcome.fragmented_received > 0,
        "expected fragmented messages in smoke run"
    );
    assert!(
        outcome.stream_floor_delta > 0,
        "expected stream floor to advance proving term reuse"
    );

    let record_path = outcome.record_path.expect("record path");
    assert!(outcome.incomplete_record_path.is_none());
    assert!(
        record_path.to_string_lossy().ends_with(".jsonl"),
        "expected committed .jsonl path, got {}",
        record_path.display()
    );
    let dir_entries: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        dir_entries,
        vec![record_path.clone()],
        "no .jsonl.partial should remain after commit"
    );
    let content = std::fs::read_to_string(&record_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert!(lines.len() >= 4, "expected header, >=2 samples and summary");
    assert!(lines[0].contains("\"type\":\"header\""), "{}", lines[0]);
    assert!(
        lines[0].contains("\"sample_semantics\":\"approximate\""),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("100 ms"),
        "header should document IPC child progress cadence: {}",
        lines[0]
    );
    assert!(lines[0].contains("\"warmup_secs\":0.500"), "{}", lines[0]);
    assert!(
        lines[0].contains("\"startup_timeout_secs\":"),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("\"drain_timeout_secs\":"), "{}", lines[0]);
    assert!(
        lines[0].contains("\"shutdown_timeout_secs\":"),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("\"covers\":["), "{}", lines[0]);
    assert!(lines[0].contains("\"does_not_cover\":["), "{}", lines[0]);
    let last = lines.last().copied().unwrap_or("");
    assert!(last.contains("\"type\":\"summary\""), "{last}");
    assert!(last.contains("\"verdict\":\"pass\""), "{last}");
    assert!(last.contains("\"totals\":\"coherent\""), "{last}");
    assert!(last.contains("\"publisher_digest\":\"0x"), "{last}");
    assert!(last.contains("\"subscriber_digest\":\"0x"), "{last}");
}

#[test]
fn ipc_process_soak_smoke_runs_on_linux_and_is_refused_elsewhere() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "ipc");
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, SMOKE_DELIVERY_DURATION);
    cfg.seed = 7;
    cfg.sample_interval = Duration::from_millis(500);
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.warmup = Some(Duration::from_millis(500));
    cfg.record_dir = Some(dir.0.clone());

    let result = run_or_fail_as_hung(&cfg);
    if !cfg!(target_os = "linux") {
        let err = result.unwrap_err();
        assert!(err.contains("Linux only"), "{err}");
        return;
    }

    let outcome = result.unwrap();
    assert_eq!(outcome.verdict, Verdict::Pass, "{}", outcome.verdict);
    assert!(
        outcome.term_rotations_estimate >= SMOKE_MIN_TERM_ROTATIONS,
        "expected at least 8 term rotations got {}",
        outcome.term_rotations_estimate
    );
    assert_eq!(outcome.received, outcome.accepted);
    assert_eq!(outcome.bytes_received, outcome.bytes_accepted);
    assert_eq!(outcome.subscriber_digest, outcome.publisher_digest);
    assert_ne!(outcome.publisher_digest, INITIAL_DIGEST);
    assert!(outcome.fragmented_received > 0);
    assert!(outcome.stream_floor_delta > 0);
}

#[test]
fn stalled_embedded_subscriber_fails_with_stall_verdict_and_bounded_exit() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "stalled-embedded");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(15));
    cfg.seed = 9;
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_millis(500);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(3);
    cfg.record_dir = Some(dir.0.clone());
    cfg.stall_subscriber_after = Some(25);

    let started = Instant::now();
    let outcome = run(&cfg).unwrap();
    let elapsed = started.elapsed();

    assert!(
        matches!(outcome.verdict, Verdict::Stall { .. }),
        "expected stall verdict got {}",
        outcome.verdict
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "stalled run should exit before full duration, took {elapsed:?}"
    );
    assert_ne!(
        outcome.publisher_digest, INITIAL_DIGEST,
        "failed run should report actual publisher digest"
    );
    assert_ne!(
        outcome.subscriber_digest, INITIAL_DIGEST,
        "failed run should report actual subscriber digest"
    );
    let record_path = outcome.record_path.expect("committed failure record");
    assert!(outcome.incomplete_record_path.is_none());
    let content = std::fs::read_to_string(&record_path).unwrap();
    let last = content.lines().last().unwrap_or("");
    assert!(last.contains("\"type\":\"summary\""), "{last}");
    assert!(last.contains("\"verdict\":\"stall\""), "{last}");
    assert!(last.contains("\"totals\":\"approximate\""), "{last}");
    assert!(!last.contains("\"verdict\":\"pass\""), "{last}");
}

#[cfg(target_os = "linux")]
#[test]
fn stalled_ipc_subscriber_fails_with_stall_verdict_and_reaps_child() {
    let _guard = hold_process_fds();
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_secs(15));
    cfg.seed = 11;
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_millis(500);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(3);
    cfg.stall_subscriber_after = Some(25);

    let started = Instant::now();
    let outcome = run(&cfg).unwrap();
    let elapsed = started.elapsed();

    assert!(
        matches!(outcome.verdict, Verdict::Stall { .. }),
        "expected stall verdict got {}",
        outcome.verdict
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "stalled ipc run should exit before full duration, took {elapsed:?}"
    );
    assert_ne!(outcome.publisher_digest, INITIAL_DIGEST);
    assert_ne!(outcome.subscriber_digest, INITIAL_DIGEST);
}

/// Returns the first count past `at_least` after which the next soak message
/// does not fit in what is left of its term, so that its offer pads the term.
fn count_before_padding(seed: u64, term_length: u32, at_least: u64) -> u64 {
    use karyos_sys::frame::Flags;
    use karyos_sys::sizing::{DEFAULT_MTU, FragmentPlan};

    let plan = FragmentPlan::new(DEFAULT_MTU, Flags::NONE).unwrap();
    let mut tail = 0;
    for sequence in 0..at_least + 100_000 {
        let length = karyos_bench::soak::oracle::payload_length(seed, sequence);
        let reserved = plan.reserved(u32::try_from(length).unwrap()).unwrap();
        if tail + reserved > term_length {
            // A term filled to its last byte takes no padding.
            if sequence > at_least && tail < term_length {
                return sequence;
            }
            tail = 0;
        }
        tail += reserved;
    }
    panic!("no padded term found for seed {seed}");
}

/// How often [`run_with_enough_samples`] runs a soak at most.
#[cfg(feature = "test-hooks")]
const MAX_SHORT_RUNS: usize = 5;

/// Runs a soak, and runs it again if the host was too slow for the samples that
/// every run needs.
///
/// A run of a second or two on a loaded host can end with one sample. The soak
/// then rightly calls it invalid, before it comes to what the test is about
/// (karyos#1737). Only that verdict leads to another run, and only if the record
/// of the short run failed by nothing but the fault that `cfg` injects.
///
/// # Panics
///
/// If [`MAX_SHORT_RUNS`] runs had too few samples, or the record of a short run
/// failed by itself: an outcome with too few samples is never returned.
#[cfg(feature = "test-hooks")]
fn run_with_enough_samples(cfg: &SoakConfig) -> karyos_bench::soak::SoakOutcome {
    let injected = [
        (cfg.fail_record_sync, "injected record sync failure"),
        (
            cfg.fail_record_dir_open,
            "injected record directory open failure",
        ),
        (
            cfg.fail_record_dir_sync,
            "injected record directory sync failure",
        ),
    ];
    let mut last = String::new();
    for _ in 0..MAX_SHORT_RUNS {
        let outcome = run(cfg).unwrap();
        let too_few = matches!(
            &outcome.verdict,
            Verdict::Invalid { detail }
                if detail.starts_with("only ")
                    && detail.contains(&format!(
                        " samples observed; minimum required is {MIN_REQUIRED_SAMPLES}"
                    ))
        );
        if !too_few {
            return outcome;
        }
        if let Some(diagnostic) = &outcome.record_diagnostic {
            assert!(
                injected
                    .iter()
                    .any(|(set, cause)| *set && diagnostic.ends_with(cause)),
                "the record of a run with too few samples failed by itself: {diagnostic}"
            );
        }
        // The record of the short run goes: the tests look at what is in there.
        if let Some(dir) = &cfg.record_dir {
            std::fs::remove_dir_all(dir).unwrap();
            std::fs::create_dir_all(dir).unwrap();
        }
        last = outcome.verdict.to_string();
    }
    panic!("{MAX_SHORT_RUNS} runs had too few samples, the last one: {last}");
}

/// What the verdict of a run with the clock fault `fault` says.
#[cfg(feature = "test-hooks")]
fn clock_fault_text(fault: karyos_bench::soak::ClockFault) -> &'static str {
    use karyos_bench::soak::ClockFault;
    match fault {
        ClockFault::GapCrossingPublishEnd
        | ClockFault::GapDuringDrain
        | ClockFault::GapDuringShutdown => "sampler gap of ",
        ClockFault::WallJumpDuringDrain | ClockFault::WallJumpDuringShutdown => "wall clock delta ",
    }
}

/// Runs a soak that ends on the padding of a term, written after a poll of the
/// drained subscriber found nothing and before it sees its drain target
/// (karyos#1548).
#[cfg(feature = "test-hooks")]
fn assert_a_run_that_ends_on_padding_passes(mode: SoakMode) {
    let _guard = hold_process_fds();
    let mut cfg = SoakConfig::new(mode, Duration::from_millis(1200));
    cfg.seed = 61;
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.drain_timeout = Duration::from_secs(5);
    cfg.shutdown_timeout = Duration::from_secs(5);
    // The rate keeps the last message behind the end of the startup window, so
    // that terms are still reclaimed after the baseline.
    cfg.target_rate = Some(1000);
    let messages = count_before_padding(cfg.seed, cfg.term_length, 5000);
    cfg.pad_end_after = Some(messages);

    let outcome = run_with_enough_samples(&cfg);
    assert_eq!(outcome.verdict, Verdict::Pass, "{}", outcome.verdict);
    assert_eq!(outcome.accepted, messages);
    assert_eq!(outcome.received, messages);
}

#[cfg(feature = "test-hooks")]
#[test]
fn an_embedded_run_that_ends_on_the_padding_of_a_term_passes() {
    assert_a_run_that_ends_on_padding_passes(SoakMode::Embedded);
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
#[test]
fn an_ipc_run_that_ends_on_the_padding_of_a_term_passes() {
    assert_a_run_that_ends_on_padding_passes(SoakMode::IpcProcess);
}

fn find_same_length_other_seed(seed: u64) -> u64 {
    let target_len = karyos_bench::soak::oracle::payload_length(seed, 0);
    for candidate in (seed + 1)..(seed + 100_000) {
        if karyos_bench::soak::oracle::payload_length(candidate, 0) == target_len {
            return candidate;
        }
    }
    panic!("no matching length seed found for {seed}");
}

#[test]
fn subscriber_seed_mismatch_fails_with_oracle_checksum_in_embedded_mode() {
    let _guard = hold_process_fds();
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(10));
    cfg.seed = 100;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "{}",
        outcome.verdict
    );
}

#[cfg(target_os = "linux")]
#[test]
fn subscriber_seed_mismatch_fails_with_oracle_checksum_in_ipc_mode() {
    let _guard = hold_process_fds();
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_secs(10));
    cfg.seed = 200;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "{}",
        outcome.verdict
    );
}

#[test]
fn oracle_rejects_missing_duplicate_reordered_and_corrupted_payloads() {
    let seed = 12345;
    let mut p0 = Vec::new();
    let mut p1 = Vec::new();
    let mut p2 = Vec::new();
    let _ = fill_payload(seed, 0, &mut p0);
    let _ = fill_payload(seed, 1, &mut p1);
    let _ = fill_payload(seed, 2, &mut p2);

    // Missing message (gap).
    let mut oracle = Oracle::new(seed);
    oracle.verify(&p0).unwrap();
    assert_eq!(
        oracle.verify(&p2),
        Err(OracleFailure::Gap {
            expected: 1,
            got: 2
        })
    );

    // Duplicate message.
    let mut oracle = Oracle::new(seed);
    oracle.verify(&p0).unwrap();
    assert_eq!(
        oracle.verify(&p0),
        Err(OracleFailure::Duplicate {
            expected: 1,
            got: 0
        })
    );

    // Reordered message (backwards past immediate predecessor).
    let mut oracle = Oracle::new(seed);
    oracle.verify(&p0).unwrap();
    oracle.verify(&p1).unwrap();
    assert_eq!(
        oracle.verify(&p0),
        Err(OracleFailure::Reorder {
            expected: 2,
            got: 0
        })
    );

    // Corrupted payload byte.
    let mut oracle = Oracle::new(seed);
    let mut corrupted = p0.clone();
    if let Some(byte) = corrupted.get_mut(HEADER_BYTES) {
        *byte ^= 0xff;
    }
    assert!(matches!(
        oracle.verify(&corrupted),
        Err(OracleFailure::PayloadMismatch { .. })
    ));

    // Corrupted checksum header.
    let mut oracle = Oracle::new(seed);
    let mut bad_sum = p0.clone();
    bad_sum[12] ^= 0x01;
    assert!(matches!(
        oracle.verify(&bad_sum),
        Err(OracleFailure::ChecksumMismatch { .. })
    ));

    // Truncated header.
    let mut oracle = Oracle::new(seed);
    assert!(matches!(
        oracle.verify(&[0u8; 4]),
        Err(OracleFailure::TruncatedHeader { actual: 4 })
    ));
}

fn synthetic_snapshot(
    duty_at: u64,
    sampled_at: u64,
    commands_served: u64,
    floor: u64,
    head: u64,
    sub_pos: u64,
) -> CounterSnapshot {
    let mut cells = BTreeMap::new();
    for label in ZERO_COUNTERS {
        cells.insert(
            label.to_string(),
            CounterCell {
                type_id: TYPE_EVENTS,
                value: 0,
            },
        );
    }
    for label in BASELINE_COUNTERS {
        cells.insert(
            label.to_string(),
            CounterCell {
                type_id: TYPE_GAUGE,
                value: 2,
            },
        );
    }
    cells.insert(
        "commands served".to_string(),
        CounterCell {
            type_id: TYPE_EVENTS,
            value: commands_served,
        },
    );
    cells.insert(
        "conductor duty at".to_string(),
        CounterCell {
            type_id: TYPE_TIMESTAMP,
            value: duty_at,
        },
    );
    cells.insert(
        "positions sampled at".to_string(),
        CounterCell {
            type_id: TYPE_TIMESTAMP,
            value: sampled_at,
        },
    );
    cells.insert(
        "positions epoch".to_string(),
        CounterCell {
            type_id: TYPE_GAUGE,
            value: 2,
        },
    );
    cells.insert(
        "stream floor".to_string(),
        CounterCell {
            type_id: TYPE_POSITION,
            value: floor,
        },
    );
    cells.insert(
        "stream head".to_string(),
        CounterCell {
            type_id: TYPE_POSITION,
            value: head,
        },
    );
    cells.insert(
        "stream limit".to_string(),
        CounterCell {
            type_id: TYPE_POSITION,
            value: head + 1024,
        },
    );
    cells.insert(
        "subscriber position generation 0 cell 0".to_string(),
        CounterCell {
            type_id: TYPE_POSITION,
            value: sub_pos,
        },
    );
    cells.insert(
        "hand-over entries held".to_string(),
        CounterCell {
            type_id: TYPE_GAUGE,
            value: 0,
        },
    );
    cells.insert(
        LOANS_OUTSTANDING.to_string(),
        CounterCell {
            type_id: TYPE_GAUGE,
            value: 1,
        },
    );
    cells.insert(
        SLOTS_QUARANTINED.to_string(),
        CounterCell {
            type_id: TYPE_GAUGE,
            value: 0,
        },
    );
    cells.insert(
        "spare reservations in use".to_string(),
        CounterCell {
            type_id: TYPE_GAUGE,
            value: 2,
        },
    );
    CounterSnapshot { cells }
}

fn all_required_metrics() -> RequiredResourceMetrics {
    RequiredResourceMetrics {
        rss_bytes: true,
        fd_count: true,
        threads: true,
    }
}

fn synthetic_res(pid: u32, rss_bytes: u64, fd_count: u64, threads: u64) -> ProcessResources {
    ProcessResources {
        pid,
        rss_bytes: Some(rss_bytes),
        hwm_bytes: Some(rss_bytes),
        rss_anon_bytes: Some(rss_bytes),
        rss_shmem_bytes: Some(0),
        fd_count: Some(fd_count),
        threads: Some(threads),
    }
}

/// A copied trace point has the name that its client gave it, and a network
/// backend names its counters too. Neither replaces a counter of the driver.
#[test]
fn a_snapshot_has_only_the_counters_of_the_driver() {
    let client = CounterKeys {
        kind: KIND_CLIENT,
        participant: 7,
        ..CounterKeys::DRIVER
    };
    let stream = CounterKeys {
        stream: 3,
        ..CounterKeys::DRIVER
    };
    let subscriber = CounterKeys {
        kind: KIND_SUBSCRIBER,
        participant: 5,
        ..stream
    };
    let position = "subscriber position generation 0 cell 0";
    let own = [
        (TYPE_GAUGE, "terminal", CounterKeys::DRIVER),
        (TYPE_EVENTS, "clients faulty", CounterKeys::DRIVER),
        (TYPE_EVENTS, "commands served", CounterKeys::DRIVER),
        (TYPE_TIMESTAMP, "conductor duty at", CounterKeys::DRIVER),
        (TYPE_POSITION, "stream head", stream),
        (TYPE_POSITION, position, subscriber),
    ];
    let foreign = [
        (TYPE_TRACE_POINT, client),
        (TYPE_BACKEND_EVENT, CounterKeys::DRIVER),
        (TYPE_BACKEND_GAUGE, CounterKeys::DRIVER),
    ];
    let (mut manager, reader) = counters(own.len() * 4 + 3).unwrap();
    let mut held = Vec::new();
    let mut add = |type_id, label: &str, keys, value| {
        let counter = manager.allocate_keyed(type_id, label, keys).unwrap();
        counter.set(value);
        held.push(counter);
    };
    // Before the driver's and after them: neither order may decide.
    for (type_id, keys) in foreign {
        for (_, label, _) in &own[..3] {
            add(type_id, label, keys, 99);
        }
        add(type_id, "positions epoch", keys, 99);
    }
    for (type_id, label, keys) in own {
        add(type_id, label, keys, 1);
    }
    for (type_id, keys) in foreign {
        for (_, label, _) in &own[3..] {
            add(type_id, label, keys, 99);
        }
    }

    let snapshot = CounterSnapshot::capture(&reader);
    let found: Vec<_> = snapshot
        .cells
        .iter()
        .map(|(label, cell)| (label.as_str(), cell.type_id, cell.value))
        .collect();
    let mut wanted = own.map(|(type_id, label, _)| (label, type_id, 1));
    wanted.sort_unstable();
    assert_eq!(found, wanted);
    assert_eq!(snapshot.value("positions epoch"), None);
}

#[test]
fn monitor_controls_fail_for_each_intended_counter_resource_and_clock_violation() {
    let cfg = MonitorConfig {
        term_length: 64 * 1024,
        sample_interval: Duration::from_secs(1),
        warmup: Duration::from_secs(1),
        rss_slack_bytes: 1024 * 1024,
        required_metrics: all_required_metrics(),
    };

    // Frozen timestamp counter.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let frozen = synthetic_snapshot(100, 200, 10, 0, 2048, 2048);
    let res = [synthetic_res(1, 10_000_000, 10, 4)];
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(2),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &frozen,
            resources: &res,
        })
        .unwrap_err();
    assert_eq!(err.code(), "fail:frozen_counter");

    // Decreasing event counter.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let decreased = synthetic_snapshot(200, 200, 9, 0, 2048, 2048);
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(2),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &decreased,
            resources: &res,
        })
        .unwrap_err();
    assert_eq!(err.code(), "fail:event_counter_decreased");

    // Non-zero zero-set counter.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let mut nonzero = synthetic_snapshot(200, 200, 10, 0, 2048, 2048);
    nonzero.cells.get_mut("terminal").unwrap().value = 1;
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(2),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &nonzero,
            resources: &res,
        })
        .unwrap_err();
    assert_eq!(err.code(), "fail:nonzero_counter");

    // Extra file descriptor after warmup.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let s1 = synthetic_snapshot(200, 200, 10, 0, 2048, 2048);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(2),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s1,
        resources: &[synthetic_res(1, 10_000_000, 10, 4)],
    })
    .unwrap();
    let s2 = synthetic_snapshot(300, 300, 10, 0, 3072, 3072);
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(3),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &s2,
            resources: &[synthetic_res(1, 10_000_000, 11, 4)],
        })
        .unwrap_err();
    assert_eq!(err.code(), "fail:fd_growth");

    // RSS growth beyond slack after warmup (first window of 5 at 10 MB, then growth to 15 MB).
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let mut triggered = None;
    for step in 1..=10u64 {
        let snap = synthetic_snapshot(
            100 + step * 100,
            100 + step * 100,
            10,
            0,
            1024 + step * 1024,
            1024 + step * 1024,
        );
        let rss = if step <= 5 { 10_000_000 } else { 15_000_000 };
        if let Err(v) = mon.observe(&SampleInput {
            elapsed: Duration::from_secs(1 + step),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &snap,
            resources: &[synthetic_res(1, rss, 10, 4)],
        }) {
            triggered = Some(v);
            break;
        }
    }
    assert_eq!(
        triggered.expect("expected rss_growth").code(),
        "fail:rss_growth"
    );

    // Host suspend / clock divergence yields invalid, never pass.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let s1 = synthetic_snapshot(200, 200, 10, 0, 2048, 2048);
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(2),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 20_000,
            counters: &s1,
            resources: &res,
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalid");
    assert!(!err.is_pass());

    // Missing term reclamation at end fails after minimum valid samples.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let s1 = synthetic_snapshot(200, 200, 10, 0, 2048, 2048);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(2),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s1,
        resources: &res,
    })
    .unwrap();
    let s2 = synthetic_snapshot(300, 300, 10, 0, 3072, 3072);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(3),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s2,
        resources: &res,
    })
    .unwrap();
    let err = mon.check_end(&s2, &[1]).unwrap_err();
    assert_eq!(err.code(), "fail:no_term_reclamation");
}

#[test]
fn monitor_detects_rss_growth_in_short_runs_and_refuses_a_single_reading() {
    let cfg = MonitorConfig {
        term_length: 64 * 1024,
        sample_interval: Duration::from_secs(1),
        warmup: Duration::from_secs(2),
        rss_slack_bytes: 1024 * 1024,
        required_metrics: all_required_metrics(),
    };
    let observe = |mon: &mut MonitorState, step: u64, rss: u64| {
        let snap = synthetic_snapshot(
            100 + step * 100,
            100 + step * 100,
            10,
            step * 64,
            1024 + step * 1024,
            1024 + step * 1024,
        );
        let result = mon.observe(&SampleInput {
            elapsed: Duration::from_secs(step),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &snap,
            resources: &[synthetic_res(1, rss, 10, 4)],
        });
        (snap, result)
    };

    // Steady growth of 10 MB per sample must fail at every history length for
    // which both windows once held the same samples.
    for readings in 2..=5u64 {
        let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
        let mut mon = MonitorState::new(cfg, base).unwrap();
        let failed = (2..2 + readings)
            .find_map(|step| observe(&mut mon, step, step * 10_000_000).1.err())
            .unwrap_or_else(|| panic!("growth over {readings} readings was not detected"));
        assert_eq!(failed.code(), "fail:rss_growth");
    }

    // Growth within the slack still passes with the minimum of two readings.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    observe(&mut mon, 2, 10_000_000).1.unwrap();
    let (last, result) = observe(&mut mon, 3, 10_500_000);
    result.unwrap();
    assert_eq!(mon.check_end(&last, &[1]).unwrap(), 192);

    // Two samples of which one follows warmup: nothing to compare, so invalid.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    observe(&mut mon, 1, 10_000_000).1.unwrap();
    let (last, result) = observe(&mut mon, 2, 90_000_000);
    result.unwrap();
    assert_eq!(mon.samples_checked(), 2);
    let err = mon.check_end(&last, &[1]).unwrap_err();
    assert_eq!(err.code(), "invalid");
    assert!(err.detail().contains("post-warmup"), "{err}");
}

#[test]
fn monitor_enforces_loan_bounds_drain_equality_and_completeness() {
    let cfg = MonitorConfig {
        term_length: 64 * 1024,
        sample_interval: Duration::from_secs(1),
        warmup: Duration::from_secs(1),
        rss_slack_bytes: 1024 * 1024,
        required_metrics: all_required_metrics(),
    };
    let res = [synthetic_res(1, 10_000_000, 10, 4)];

    // Embedded baseline loans=2 (under traffic), final loans=1 (standing write loan) passes.
    let mut base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    base.cells.get_mut(LOANS_OUTSTANDING).unwrap().value = 2;
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let mut s1 = synthetic_snapshot(200, 200, 10, 64, 2048, 2048);
    s1.cells.get_mut(LOANS_OUTSTANDING).unwrap().value = 2;
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(2),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s1,
        resources: &res,
    })
    .unwrap();
    let s2 = synthetic_snapshot(300, 300, 10, 128, 3072, 3072);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(3),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s2,
        resources: &res,
    })
    .unwrap();
    assert_eq!(mon.check_end(&s2, &[1]).unwrap(), 128);

    // Final loans=2 fails check_end.
    let mut final_two_loans = s2.clone();
    final_two_loans
        .cells
        .get_mut(LOANS_OUTSTANDING)
        .unwrap()
        .value = 2;
    assert_eq!(
        mon.check_end(&final_two_loans, &[1]).unwrap_err().code(),
        "fail:gauge_not_at_baseline"
    );

    // Unread tail (subscriber_position < stream_head) fails drain_incomplete.
    let trailing = synthetic_snapshot(300, 300, 10, 128, 4096, 3072);
    assert_eq!(
        mon.check_end(&trailing, &[1]).unwrap_err().code(),
        "fail:drain_incomplete"
    );

    // In-flight loans > 2 fails gauge_out_of_bounds.
    let mut three_loans = synthetic_snapshot(400, 400, 10, 128, 4096, 4096);
    three_loans.cells.get_mut(LOANS_OUTSTANDING).unwrap().value = 3;
    assert_eq!(
        mon.observe(&SampleInput {
            elapsed: Duration::from_secs(4),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &three_loans,
            resources: &res,
        })
        .unwrap_err()
        .code(),
        "fail:gauge_out_of_bounds"
    );

    // The slot of the publication's standing loan may be quarantined, in
    // flight and at the end; a second one fails both checks. At the end the
    // head must be at a term end, or the loan does not explain the slot.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let quarantined = |at: u64, position: u64, slots: u64| {
        let mut snap = synthetic_snapshot(at, at, 10, 128, position, position);
        snap.cells.get_mut(SLOTS_QUARANTINED).unwrap().value = slots;
        snap
    };
    for step in 1..=2u64 {
        mon.observe(&SampleInput {
            elapsed: Duration::from_secs(1 + step),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &quarantined(100 + step * 100, 1024 + step * 1024, MAX_QUARANTINED_SLOTS),
            resources: &res,
        })
        .unwrap();
    }
    let term_end = u64::from(cfg.term_length);
    assert_eq!(
        mon.check_end(&quarantined(300, term_end, MAX_QUARANTINED_SLOTS), &[1])
            .unwrap(),
        128
    );
    let inside_a_term = quarantined(300, term_end + 1024, MAX_QUARANTINED_SLOTS);
    assert_eq!(
        mon.check_end(&inside_a_term, &[1]).unwrap_err().code(),
        "fail:gauge_not_at_baseline"
    );
    let above = quarantined(400, 4096, MAX_QUARANTINED_SLOTS + 1);
    assert_eq!(
        mon.check_end(&above, &[1]).unwrap_err().code(),
        "fail:gauge_out_of_bounds"
    );
    assert_eq!(
        mon.observe(&SampleInput {
            elapsed: Duration::from_secs(4),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &above,
            resources: &res,
        })
        .unwrap_err()
        .code(),
        "fail:gauge_out_of_bounds"
    );
    assert_eq!(
        MonitorState::new(cfg, above).unwrap_err().code(),
        "fail:gauge_out_of_bounds"
    );

    // Missing required counter label fails missing_counter.
    let mut missing = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    missing.cells.remove("terminal");
    assert_eq!(
        MonitorState::new(cfg, missing).unwrap_err().code(),
        "fail:missing_counter"
    );

    // Fewer than 2 samples yields invalid, never pass.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let s1 = synthetic_snapshot(200, 200, 10, 128, 2048, 2048);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(2),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s1,
        resources: &res,
    })
    .unwrap();
    assert_eq!(mon.check_end(&s1, &[1]).unwrap_err().code(), "invalid");

    // Warmup exceeding all samples yields invalid (no post-warmup resource reading).
    let long_warmup_cfg = MonitorConfig {
        warmup: Duration::from_secs(10),
        ..cfg
    };
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(long_warmup_cfg, base).unwrap();
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(1),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &synthetic_snapshot(200, 200, 10, 64, 2048, 2048),
        resources: &res,
    })
    .unwrap();
    let s2 = synthetic_snapshot(300, 300, 10, 128, 3072, 3072);
    mon.observe(&SampleInput {
        elapsed: Duration::from_secs(2),
        mono_delta: Duration::from_secs(1),
        wall_delta_ms: 1000,
        counters: &s2,
        resources: &res,
    })
    .unwrap();
    assert_eq!(mon.check_end(&s2, &[1]).unwrap_err().code(), "invalid");

    // Missing required resource metric (e.g. failed /proc read -> None) yields invalid.
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mut mon = MonitorState::new(cfg, base).unwrap();
    let mut missing_fd = synthetic_res(1, 10_000_000, 10, 4);
    missing_fd.fd_count = None;
    let err = mon
        .observe(&SampleInput {
            elapsed: Duration::from_secs(2),
            mono_delta: Duration::from_secs(1),
            wall_delta_ms: 1000,
            counters: &synthetic_snapshot(200, 200, 10, 64, 2048, 2048),
            resources: &[missing_fd],
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalid");
}

#[test]
fn validate_final_totals_rejects_zero_count_byte_and_digest_mismatches() {
    let ok = FinalTotals {
        accepted: 100,
        received: 100,
        bytes_accepted: 64_000,
        bytes_received: 64_000,
        publisher_digest: 0x1234_5678_9abc_def0,
        subscriber_digest: 0x1234_5678_9abc_def0,
    };
    validate_final_totals(&ok).unwrap();

    let zero = FinalTotals {
        accepted: 0,
        received: 0,
        bytes_accepted: 0,
        bytes_received: 0,
        ..ok
    };
    assert_eq!(
        validate_final_totals(&zero).unwrap_err().code(),
        "fail:zero_messages"
    );

    let count_mismatch = FinalTotals { received: 99, ..ok };
    assert_eq!(
        validate_final_totals(&count_mismatch).unwrap_err().code(),
        "fail:count_mismatch"
    );

    let byte_mismatch = FinalTotals {
        bytes_received: 63_999,
        ..ok
    };
    assert_eq!(
        validate_final_totals(&byte_mismatch).unwrap_err().code(),
        "fail:byte_mismatch"
    );

    let digest_mismatch = FinalTotals {
        subscriber_digest: 0xfeed_face_cafe_babe,
        ..ok
    };
    assert_eq!(
        validate_final_totals(&digest_mismatch).unwrap_err().code(),
        "fail:digest_mismatch"
    );
}

#[test]
fn record_writer_stages_partial_commits_atomically_without_overwrite_and_handles_sync_failure() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "collision");
    let mut w1 = RecordWriter::create(&dir.0, "abc1234").unwrap();
    let mut w2 = RecordWriter::create(&dir.0, "abc1234").unwrap();
    assert_ne!(w1.partial_path(), w2.partial_path());
    assert!(
        w1.partial_path()
            .to_string_lossy()
            .ends_with(".jsonl.partial")
    );
    assert!(
        w2.partial_path()
            .to_string_lossy()
            .ends_with(".jsonl.partial")
    );
    assert!(w1.committed_path().is_none());

    w1.write_line("{\"first\":1}").unwrap();
    w2.write_line("{\"second\":2}").unwrap();

    // Pre-create a colliding `.jsonl` with the exact target name that `w1`
    // would otherwise pick, and verify atomic publication never clobbers it.
    let expected_first_target = PathBuf::from(
        w1.partial_path()
            .to_string_lossy()
            .strip_suffix(".partial")
            .unwrap(),
    );
    std::fs::write(&expected_first_target, "{\"existing\":true}\n").unwrap();

    let p1 = w1.commit_summary("{\"type\":\"summary\",\"n\":1}").unwrap();
    let p2 = w2.commit_summary("{\"type\":\"summary\",\"n\":2}").unwrap();

    assert_ne!(p1, expected_first_target);
    assert_ne!(p1, p2);
    assert_eq!(w1.committed_path(), Some(p1.as_path()));
    assert_eq!(w2.committed_path(), Some(p2.as_path()));
    assert!(!w1.partial_path().exists());
    assert!(!w2.partial_path().exists());
    assert_eq!(
        std::fs::read_to_string(&expected_first_target)
            .unwrap()
            .trim(),
        "{\"existing\":true}"
    );
    assert!(
        std::fs::read_to_string(&p1)
            .unwrap()
            .contains("\"first\":1")
    );
    assert!(
        std::fs::read_to_string(&p2)
            .unwrap()
            .contains("\"second\":2")
    );

    // Injected sync failure leaves `.jsonl.partial` and never publishes `.jsonl`.
    #[cfg(feature = "test-hooks")]
    {
        let sync_dir = TempDir::new(&guard, "sync-fail");
        let mut w_fail = RecordWriter::create(&sync_dir.0, "abc1234").unwrap();
        w_fail.write_line("{\"type\":\"header\"}").unwrap();
        let err = w_fail
            .commit_summary_with("{\"type\":\"summary\",\"verdict\":\"pass\"}", |_| {
                Err(std::io::Error::other("injected sync failure"))
            })
            .unwrap_err();
        assert!(err.contains("sync record file"), "{err}");
        assert!(w_fail.committed_path().is_none());
        assert!(w_fail.partial_path().exists());
        let entries: Vec<_> = std::fs::read_dir(&sync_dir.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries, vec![w_fail.partial_path().to_path_buf()]);
        assert!(
            entries
                .iter()
                .all(|p| !p.to_string_lossy().ends_with(".jsonl")),
            "sync failure must never expose a .jsonl file: {entries:?}"
        );
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn record_writer_enforces_file_sync_dir_open_link_dir_sync_then_cleanup_order() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "publish-order");
    let mut writer = RecordWriter::create(&dir.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let expected_final = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());

    let steps = std::cell::RefCell::new(Vec::new());
    let final_path = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            |file| {
                assert!(partial.exists(), "partial must exist during file sync");
                assert!(
                    !expected_final.exists(),
                    "final link must not exist before file sync"
                );
                steps.borrow_mut().push("file_sync");
                file.sync_data()
            },
            |record_dir| {
                assert_eq!(*steps.borrow(), vec!["file_sync"]);
                assert!(
                    !expected_final.exists(),
                    "final link must not exist before directory open"
                );
                steps.borrow_mut().push("open_dir");
                std::fs::File::open(record_dir)
            },
            |dir_file| {
                assert_eq!(*steps.borrow(), vec!["file_sync", "open_dir"]);
                assert!(
                    partial.exists(),
                    "partial staging file must remain until directory sync succeeds"
                );
                assert!(
                    expected_final.exists(),
                    "final link must exist before directory sync"
                );
                steps.borrow_mut().push("dir_sync");
                dir_file.sync_all()
            },
        )
        .unwrap();

    assert_eq!(*steps.borrow(), vec!["file_sync", "open_dir", "dir_sync"]);
    assert_eq!(final_path, expected_final);
    assert_eq!(writer.committed_path(), Some(final_path.as_path()));
    assert!(writer.cleanup_diagnostic().is_none());
    assert!(final_path.exists());
    assert!(
        !partial.exists(),
        "best-effort cleanup should remove partial after directory sync"
    );
    assert!(writer.write_line("{\"extra\":true}").is_err());
    assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());
}

#[cfg(feature = "test-hooks")]
#[test]
fn record_writer_directory_open_failure_prevents_publication_and_refuses_retry() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "dir-open-fail");
    let mut writer = RecordWriter::create(&dir.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();

    let mut dir_sync_called = false;
    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |_| Err(std::io::Error::other("injected directory open failure")),
            |_| {
                dir_sync_called = true;
                Ok(())
            },
        )
        .expect_err("directory open failure must fail commit");
    assert!(err.contains("open record directory"), "{err}");
    assert!(err.contains("injected directory open failure"), "{err}");
    assert!(!dir_sync_called);
    assert!(writer.committed_path().is_none());
    assert!(partial.exists());

    let entries: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, vec![partial.clone()]);

    // Neither further writes nor a second commit attempt can succeed after failure.
    assert!(writer.write_line("{\"extra\":true}").is_err());
    let retry_err = writer
        .commit_summary("{\"type\":\"summary\",\"verdict\":\"pass\"}")
        .expect_err("retry after failed commit must be refused");
    assert!(retry_err.contains("already failed"), "{retry_err}");
    assert!(writer.committed_path().is_none());
    let entries_after: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries_after, vec![partial]);
}

#[cfg(feature = "test-hooks")]
#[test]
fn record_writer_directory_sync_failure_rolls_back_and_preserves_partial() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "dir-sync-fail");
    let mut writer = RecordWriter::create(&dir.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();

    let mut dir_sync_calls = 0u32;
    let res = writer.commit_summary_with_dir_sync(
        "{\"type\":\"summary\",\"verdict\":\"pass\"}",
        std::fs::File::sync_data,
        |dir| std::fs::File::open(dir),
        |_| {
            dir_sync_calls += 1;
            if dir_sync_calls == 1 {
                assert!(
                    partial.exists(),
                    "partial staging file must still exist during directory sync"
                );
                Err(std::io::Error::other("injected directory sync failure"))
            } else {
                Ok(())
            }
        },
    );
    let err = res.expect_err("directory sync failure must fail commit");
    assert!(err.contains("injected directory sync failure"), "{err}");
    assert!(writer.committed_path().is_none());
    assert!(
        partial.exists(),
        "partial file must be preserved on failure"
    );
    assert_eq!(
        dir_sync_calls, 2,
        "expected publish sync plus rollback sync"
    );
    let entries: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, vec![partial.clone()]);

    // Retry and further writes must remain refused.
    assert!(writer.write_line("{\"after_fail\":true}").is_err());
    let retry_err = writer
        .commit_summary("{\"type\":\"summary\",\"verdict\":\"pass\"}")
        .expect_err("duplicate commit after directory sync failure must fail");
    assert!(retry_err.contains("already failed"), "{retry_err}");
    assert!(writer.committed_path().is_none());
    let entries_after: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries_after, vec![partial]);
}

#[cfg(feature = "test-hooks")]
#[test]
fn record_writer_rollback_surfaces_both_errors_and_never_deletes_preexisting_or_replacement() {
    let guard = hold_process_fds();
    // Case 1: primary directory sync fails AND rollback directory sync also fails.
    let dir_both = TempDir::new(&guard, "dir-sync-both-fail");
    let mut writer = RecordWriter::create(&dir_both.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();

    let mut calls = 0u32;
    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| std::fs::File::open(d),
            |_| {
                calls += 1;
                if calls == 1 {
                    Err(std::io::Error::other("primary directory sync error"))
                } else {
                    Err(std::io::Error::other("rollback directory sync error"))
                }
            },
        )
        .expect_err("double sync failure must fail");
    assert!(err.contains("primary directory sync error"), "{err}");
    assert!(err.contains("rollback directory sync error"), "{err}");
    assert!(writer.committed_path().is_none());
    assert!(partial.exists());
    let entries: Vec<_> = std::fs::read_dir(&dir_both.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, vec![partial]);

    // Case 2: same-length replacement at final path before rollback is never
    // deleted (file length is not identity), and both errors surface.
    let dir_replace = TempDir::new(&guard, "dir-sync-replace-same-len");
    let mut writer = RecordWriter::create(&dir_replace.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let expected_final = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());
    let mut same_len_payload = Vec::new();

    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| std::fs::File::open(d),
            |_| {
                let staged_len = usize::try_from(std::fs::metadata(&partial).unwrap().len())
                    .expect("small staged file length");
                same_len_payload = vec![b'X'; staged_len];
                std::fs::remove_file(&expected_final).unwrap();
                std::fs::write(&expected_final, &same_len_payload).unwrap();
                assert_eq!(
                    std::fs::metadata(&expected_final).unwrap().len(),
                    std::fs::metadata(&partial).unwrap().len(),
                    "replacement must match staged file length"
                );
                Err(std::io::Error::other("primary directory sync error"))
            },
        )
        .expect_err("directory sync failure with same-length replacement must fail");
    assert!(err.contains("primary directory sync error"), "{err}");
    assert!(err.contains("rollback skipped"), "{err}");
    assert!(err.contains("both links may remain"), "{err}");
    assert!(writer.committed_path().is_none());
    assert!(partial.exists());
    assert_eq!(
        std::fs::read(&expected_final).unwrap(),
        same_len_payload,
        "rollback must never delete or overwrite a same-length replacement file"
    );

    // Case 3: collision with preexisting .jsonl rolls back only this writer's link.
    let dir_collision = TempDir::new(&guard, "dir-sync-collision");
    let mut writer = RecordWriter::create(&dir_collision.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let preexisting = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());
    std::fs::write(&preexisting, "{\"preexisting\":true}\n").unwrap();

    let mut calls = 0u32;
    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| std::fs::File::open(d),
            |_| {
                calls += 1;
                if calls == 1 {
                    Err(std::io::Error::other("collision dir sync error"))
                } else {
                    Ok(())
                }
            },
        )
        .expect_err("collision dir sync failure must fail");
    assert!(err.contains("collision dir sync error"), "{err}");
    assert!(writer.committed_path().is_none());
    assert!(partial.exists());
    assert_eq!(
        std::fs::read_to_string(&preexisting).unwrap(),
        "{\"preexisting\":true}\n",
        "rollback must never touch preexisting colliding .jsonl"
    );
    let mut entries: Vec<_> = std::fs::read_dir(&dir_collision.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    let mut expected = vec![partial, preexisting];
    expected.sort();
    assert_eq!(entries, expected);

    // Case 4: file sync failure also locks out retry and further writes.
    let dir_file_sync = TempDir::new(&guard, "file-sync-retry");
    let mut writer = RecordWriter::create(&dir_file_sync.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let _ = writer
        .commit_summary_with("{\"type\":\"summary\",\"verdict\":\"pass\"}", |_| {
            Err(std::io::Error::other("injected file sync error"))
        })
        .expect_err("file sync failure must fail");
    assert!(writer.write_line("{\"more\":1}").is_err());
    assert!(
        writer
            .commit_summary("{\"type\":\"summary\",\"verdict\":\"pass\"}")
            .is_err()
    );
    assert!(writer.committed_path().is_none());
    let entries: Vec<_> = std::fs::read_dir(&dir_file_sync.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, vec![partial]);
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "test-hooks"))]
#[test]
fn record_writer_never_follows_final_symlinks_and_refuses_or_preserves_staged_partial_replacements()
{
    let guard = hold_process_fds();
    use std::os::unix::fs::symlink;

    // Case 1: final path replaced by a symlink pointing to the staged partial
    // file itself (same target inode if followed) must NOT be deleted on rollback.
    let dir_sym_self = TempDir::new(&guard, "dir-sync-symlink-self");
    let mut writer = RecordWriter::create(&dir_sym_self.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let expected_final = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());

    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| std::fs::File::open(d),
            |_| {
                std::fs::remove_file(&expected_final).unwrap();
                symlink(&partial, &expected_final).unwrap();
                Err(std::io::Error::other("symlink self dir sync error"))
            },
        )
        .expect_err("directory sync failure with final symlink must fail");
    assert!(err.contains("symlink self dir sync error"), "{err}");
    assert!(err.contains("rollback skipped"), "{err}");
    assert!(writer.committed_path().is_none());
    assert!(
        std::fs::symlink_metadata(&expected_final)
            .unwrap()
            .file_type()
            .is_symlink(),
        "rollback must never follow or delete a final symlink"
    );
    assert!(partial.exists());

    // Case 2: staged partial replaced by a same-length regular file before
    // hard_link fails closed before creating any final link and leaves the
    // replacement intact.
    let dir_partial_pre = TempDir::new(&guard, "staged-partial-replace-pre");
    let mut writer = RecordWriter::create(&dir_partial_pre.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let expected_final = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());
    let mut replacement_bytes = Vec::new();

    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| {
                let staged_len = usize::try_from(std::fs::metadata(&partial).unwrap().len())
                    .expect("small staged file length");
                replacement_bytes = vec![b'R'; staged_len];
                std::fs::remove_file(&partial).unwrap();
                std::fs::write(&partial, &replacement_bytes).unwrap();
                std::fs::File::open(d)
            },
            std::fs::File::sync_all,
        )
        .expect_err("staged partial replacement before hard_link must fail closed");
    assert!(
        err.contains("no longer refers to staged file before publication"),
        "{err}"
    );
    assert!(writer.committed_path().is_none());
    assert!(
        !expected_final.exists(),
        "no final link may be created when staged partial was replaced"
    );
    assert_eq!(
        std::fs::read(&partial).unwrap(),
        replacement_bytes,
        "pre-link refusal must not delete or modify replacement file"
    );
    assert!(writer.write_line("{\"more\":true}").is_err());
    assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());

    // Case 3: staged partial replaced by a symlink before hard_link also fails
    // closed without creating any final link or touching the symlink/target.
    let dir_partial_sym = TempDir::new(&guard, "staged-partial-symlink-pre");
    let mut writer = RecordWriter::create(&dir_partial_sym.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let expected_final = PathBuf::from(partial.to_string_lossy().strip_suffix(".partial").unwrap());
    let foreign_target = dir_partial_sym.0.join("foreign.txt");
    std::fs::write(&foreign_target, "foreign\n").unwrap();

    let err = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| {
                std::fs::remove_file(&partial).unwrap();
                symlink(&foreign_target, &partial).unwrap();
                std::fs::File::open(d)
            },
            std::fs::File::sync_all,
        )
        .expect_err("staged partial symlink before hard_link must fail closed");
    assert!(
        err.contains("no longer refers to staged file before publication"),
        "{err}"
    );
    assert!(!expected_final.exists());
    assert!(
        std::fs::symlink_metadata(&partial)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(&foreign_target).unwrap(),
        "foreign\n"
    );

    // Case 4: staged partial replaced by a same-length regular file during
    // successful directory sync; publication succeeds, best-effort cleanup
    // refuses to delete the replacement, and cleanup_diagnostic reports it.
    let dir_partial_post = TempDir::new(&guard, "staged-partial-replace-post");
    let mut writer = RecordWriter::create(&dir_partial_post.0, "abc1234").unwrap();
    writer.write_line("{\"type\":\"header\"}").unwrap();
    let partial = writer.partial_path().to_path_buf();
    let mut post_replacement = Vec::new();

    let committed = writer
        .commit_summary_with_dir_sync(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            std::fs::File::sync_data,
            |d| std::fs::File::open(d),
            |dir_file| {
                dir_file.sync_all()?;
                let staged_len = usize::try_from(std::fs::metadata(&partial).unwrap().len())
                    .expect("small staged file length");
                post_replacement = vec![b'P'; staged_len];
                std::fs::remove_file(&partial).unwrap();
                std::fs::write(&partial, &post_replacement).unwrap();
                Ok(())
            },
        )
        .expect("publication after successful directory sync should succeed");
    assert_eq!(writer.committed_path(), Some(committed.as_path()));
    assert!(
        std::fs::read_to_string(&committed)
            .unwrap()
            .contains("\"verdict\":\"pass\"")
    );
    assert_eq!(
        std::fs::read(&partial).unwrap(),
        post_replacement,
        "post-publish cleanup must never delete a same-length replacement"
    );
    let diag = writer
        .cleanup_diagnostic()
        .expect("skipped post-publish cleanup must record diagnostic");
    assert!(diag.contains("cleanup skipped"), "{diag}");
    assert!(diag.contains("both links may remain"), "{diag}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn injected_record_dir_failures_prevent_pass_and_preserve_partial_in_embedded_soak() {
    let guard = hold_process_fds();
    for (tag, fail_open, expected_substr) in [
        (
            "e2e-dir-open-fail",
            true,
            "injected record directory open failure",
        ),
        (
            "e2e-dir-sync-fail",
            false,
            "injected record directory sync failure",
        ),
    ] {
        let dir = TempDir::new(&guard, tag);
        let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(2));
        cfg.seed = 19;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.stall_timeout = Duration::from_secs(5);
        cfg.record_dir = Some(dir.0.clone());
        if fail_open {
            cfg.fail_record_dir_open = true;
        } else {
            cfg.fail_record_dir_sync = true;
        }

        let outcome = run_with_enough_samples(&cfg);
        assert_eq!(
            outcome.verdict.code(),
            "fail:record_write",
            "tag={tag} verdict={}",
            outcome.verdict
        );
        assert!(!outcome.verdict.is_pass());
        assert!(
            outcome.verdict.detail().contains(expected_substr),
            "tag={tag} detail={}",
            outcome.verdict.detail()
        );
        assert!(
            outcome
                .record_diagnostic
                .as_deref()
                .is_some_and(|d| d.contains(expected_substr)),
            "tag={tag} diag={:?}",
            outcome.record_diagnostic
        );
        assert!(
            outcome.record_path.is_none(),
            "failed directory step must never expose a committed record_path"
        );
        let partial = outcome
            .incomplete_record_path
            .expect("incomplete_record_path should name the preserved partial file");
        assert!(partial.to_string_lossy().ends_with(".jsonl.partial"));
        assert!(partial.exists());

        let files: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files, vec![partial]);
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn injected_record_dir_sync_failure_preserves_earlier_causal_failure_and_propagates_diagnostics() {
    let guard = hold_process_fds();

    // Site 1 (pre-shutdown early failure): oracle checksum failure + directory sync failure.
    let dir_early = TempDir::new(&guard, "e2e-dir-sync-causal-early");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(5));
    cfg.seed = 100;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.record_dir = Some(dir_early.0.clone());
    cfg.fail_record_dir_sync = true;

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "earlier causal failure must not be overwritten by record_write: {}",
        outcome.verdict
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("secondary record commit failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected record directory sync failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .record_diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("injected record directory sync failure")),
        "{:?}",
        outcome.record_diagnostic
    );
    assert!(outcome.record_path.is_none());
    let partial = outcome
        .incomplete_record_path
        .expect("incomplete_record_path should name the preserved partial file");
    assert!(partial.to_string_lossy().ends_with(".jsonl.partial"));
    assert!(partial.exists());
    let files: Vec<_> = std::fs::read_dir(&dir_early.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files, vec![partial]);

    // Site 2 (post-shutdown failure): teardown error_log failure + directory sync failure.
    let dir_late = TempDir::new(&guard, "e2e-dir-sync-causal-late");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_millis(1200));
    cfg.seed = 47;
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.stall_timeout = Duration::from_secs(3);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.record_dir = Some(dir_late.0.clone());
    cfg.diagnostic_fault = Some(karyos_bench::soak::DiagnosticFault::ErrorDuringTeardown);
    cfg.fail_record_dir_sync = true;

    let outcome = run_with_enough_samples(&cfg);
    assert_eq!(
        outcome.verdict.code(),
        "fail:error_log",
        "post-shutdown teardown failure must not be overwritten by record_write: {}",
        outcome.verdict
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected teardown error during shutdown"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("secondary record commit failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected record directory sync failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .record_diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("injected record directory sync failure")),
        "{:?}",
        outcome.record_diagnostic
    );
    assert!(outcome.record_path.is_none());
    let partial = outcome
        .incomplete_record_path
        .expect("incomplete_record_path should name the preserved partial file");
    assert!(partial.to_string_lossy().ends_with(".jsonl.partial"));
    assert!(partial.exists());
    let files: Vec<_> = std::fs::read_dir(&dir_late.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files, vec![partial]);
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
#[test]
fn injected_record_dir_sync_failure_on_ipc_linux_preserves_earlier_failures() {
    let guard = hold_process_fds();

    // Site 3 (IPC pre-shutdown early failure): oracle checksum failure + directory sync failure.
    let dir_early = TempDir::new(&guard, "ipc-dir-sync-causal-early");
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_secs(5));
    cfg.seed = 200;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.sample_interval = Duration::from_millis(250);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.record_dir = Some(dir_early.0.clone());
    cfg.fail_record_dir_sync = true;

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "earlier IPC causal failure must not be overwritten: {}",
        outcome.verdict
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("secondary record commit failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected record directory sync failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .record_diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("injected record directory sync failure")),
        "{:?}",
        outcome.record_diagnostic
    );
    assert!(outcome.record_path.is_none());
    let partial = outcome
        .incomplete_record_path
        .expect("incomplete_record_path should name the preserved partial file");
    assert!(partial.exists());
    let files: Vec<_> = std::fs::read_dir(&dir_early.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files, vec![partial]);

    // Site 4 (IPC post-shutdown failure): teardown error_log failure + directory sync failure.
    let dir_late = TempDir::new(&guard, "ipc-dir-sync-causal-late");
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_millis(1200));
    cfg.seed = 67;
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.stall_timeout = Duration::from_secs(3);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.record_dir = Some(dir_late.0.clone());
    cfg.diagnostic_fault = Some(karyos_bench::soak::DiagnosticFault::ErrorDuringTeardown);
    cfg.fail_record_dir_sync = true;

    let outcome = run_with_enough_samples(&cfg);
    assert_eq!(
        outcome.verdict.code(),
        "fail:error_log",
        "IPC post-shutdown teardown failure must not be overwritten: {}",
        outcome.verdict
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected teardown error during shutdown"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("secondary record commit failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .verdict
            .detail()
            .contains("injected record directory sync failure"),
        "{}",
        outcome.verdict.detail()
    );
    assert!(
        outcome
            .record_diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("injected record directory sync failure")),
        "{:?}",
        outcome.record_diagnostic
    );
    assert!(outcome.record_path.is_none());
    let partial = outcome
        .incomplete_record_path
        .expect("incomplete_record_path should name the preserved partial file");
    assert!(partial.exists());
    let files: Vec<_> = std::fs::read_dir(&dir_late.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files, vec![partial]);
}

#[cfg(feature = "test-hooks")]
#[test]
fn injected_record_sync_failure_prevents_pass_and_hides_incomplete_path_from_record_path() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "e2e-sync-fail");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(2));
    cfg.seed = 17;
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.record_dir = Some(dir.0.clone());
    cfg.fail_record_sync = true;

    let outcome = run_with_enough_samples(&cfg);
    assert_eq!(
        outcome.verdict.code(),
        "fail:record_write",
        "{}",
        outcome.verdict
    );
    assert!(!outcome.verdict.is_pass());
    assert!(
        outcome.record_path.is_none(),
        "failed sync must never expose a valid record_path"
    );
    let partial = outcome
        .incomplete_record_path
        .expect("incomplete_record_path should name the partial file");
    assert!(partial.to_string_lossy().ends_with(".jsonl.partial"));
    assert!(partial.exists());

    let files: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files, vec![partial]);
}

#[test]
fn proc_status_parser_duration_parser_and_json_escaping_behave_accurately() {
    let sample = "Name:\tkaryos-bench\nVmHWM:\t   24576 kB\nVmRSS:\t   16384 kB\nRssAnon:\t    8192 kB\nRssShmem:\t    4096 kB\nThreads:\t4\n";
    let parsed = parse_proc_status(99, sample, Some(12));
    assert_eq!(parsed.rss_bytes, Some(16_384 * 1024));
    assert_eq!(parsed.hwm_bytes, Some(24_576 * 1024));
    assert_eq!(parsed.rss_anon_bytes, Some(8_192 * 1024));
    assert_eq!(parsed.rss_shmem_bytes, Some(4_096 * 1024));
    assert_eq!(parsed.threads, Some(4));
    assert_eq!(parsed.fd_count, Some(12));

    assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
    assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
    assert_eq!(parse_duration("10m").unwrap(), Duration::from_secs(600));
    assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
    assert!(parse_duration("0s").is_err());
    assert!(parse_duration("10").is_err());

    let escaped = json_string("a\"b\\c\nd\te\u{0001}");
    assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\\te\\u0001\"");
}

fn run_command_bounded(
    cmd: &mut std::process::Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, String, String), String> {
    use std::io::Read as _;
    use std::process::Stdio;

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|cause| format!("spawn failed: {cause}"))?;
    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = out_reader.join().unwrap_or_default();
                let stderr = err_reader.join().unwrap_or_default();
                return Err(format!(
                    "subprocess exceeded {timeout:?} and was killed\nstdout: {stdout}\nstderr: {stderr}"
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(cause) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(format!("try_wait failed: {cause}"));
            }
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok((status, stdout, stderr))
}

#[test]
fn positions_flush_requires_even_coherent_epoch_and_invalidates_on_timeout() {
    // Even start advances by 2; odd start finishes active pass plus one full pass.
    assert_eq!(next_coherent_positions_epoch(0), 2);
    assert_eq!(next_coherent_positions_epoch(2), 4);
    assert_eq!(next_coherent_positions_epoch(1), 4);
    assert_eq!(next_coherent_positions_epoch(3), 6);

    let snap_with_epoch = |epoch: u64| {
        let mut snap = synthetic_snapshot(200, 200, 10, 64, 2048, 2048);
        snap.cells.get_mut("positions epoch").unwrap().value = epoch;
        snap
    };

    // Odd start (3 -> target 6): rejects 4 (too early) and 5 (odd), accepts 6 (even).
    let mut seq = [3u64, 4, 5, 6].into_iter();
    let snap = wait_for_positions_flush_with(
        || snap_with_epoch(seq.next().unwrap_or(6)),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(snap.value("positions epoch"), Some(6));

    // Even start (2 -> target 4): skips 3 (odd) and 5 (odd, even though >= 4), accepts 6 (even).
    let mut seq = [2u64, 3, 5, 6].into_iter();
    let snap = wait_for_positions_flush_with(
        || snap_with_epoch(seq.next().unwrap_or(6)),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(snap.value("positions epoch"), Some(6));

    // Timeout while stuck at an odd epoch returns Invalid, never Pass or stale snapshot.
    let err = wait_for_positions_flush_with(
        || snap_with_epoch(5),
        Instant::now() + Duration::from_millis(30),
    )
    .unwrap_err();
    assert_eq!(err.code(), "invalid");
    assert!(!err.is_pass());
}

#[test]
fn baseline_waits_for_a_full_sampling_pass_and_stops_on_abort_or_deadline() {
    // At epoch 2 the capabilities are still counted as waiting: the clients
    // took them after that pass (karyos#1541).
    let snap = |epoch: u64, held: u64| {
        let mut snap = synthetic_snapshot(200, 200, 10, 0, 1024, 1024);
        snap.cells.get_mut("positions epoch").unwrap().value = epoch;
        snap.cells.get_mut("hand-over entries held").unwrap().value = held;
        snap
    };
    let soon = || Instant::now() + Duration::from_secs(1);
    let running = AtomicBool::new(false);

    let mut seq = [(2u64, 1u64), (2, 1), (3, 0), (4, 0)].into_iter();
    let base = wait_for_baseline_with(
        || {
            let (epoch, held) = seq.next().unwrap_or((4, 0));
            snap(epoch, held)
        },
        soon(),
        &running,
    )
    .unwrap();
    assert_eq!(base.value("positions epoch"), Some(4));
    assert_eq!(base.value("hand-over entries held"), Some(0));

    // Before the first pass (epoch 0), and with no subscriber position yet.
    let mut seq = [0u64, 1, 2, 4].into_iter();
    let base = wait_for_baseline_with(
        || {
            let epoch = seq.next().unwrap_or(4);
            let mut snap = snap(epoch, 0);
            if epoch < 4 {
                snap.cells.remove("subscriber position generation 0 cell 0");
            }
            snap
        },
        soon(),
        &running,
    )
    .unwrap();
    assert_eq!(base.value("positions epoch"), Some(4));

    let stuck = wait_for_baseline_with(
        || snap(2, 0),
        Instant::now() + Duration::from_millis(30),
        &running,
    )
    .unwrap_err();
    assert_eq!(stuck.code(), "timeout");
    let aborted = wait_for_baseline_with(|| snap(2, 0), soon(), &AtomicBool::new(true));
    assert_eq!(aborted.unwrap_err().code(), "fail:worker_aborted");
}

/// Why a healthy soak may show one quarantined slot: a message that ends
/// exactly at the term end leaves the publication's standing loan on that
/// term until its next append (karyos#1541).
#[test]
fn a_filled_term_is_quarantined_by_the_publication_until_its_next_append() {
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{
        AppendOptions, AppendOutcome, LogBuffer, LogBufferConfig, PollOutcome, PublicationMode,
        Role,
    };
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    let buffer = LogBuffer::new(LogBufferConfig {
        term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
        spare_slots: 2,
        max_subscribers: 1,
        mtu: DEFAULT_MTU,
        max_reserved: MIN_TERM_LENGTH / 8,
        initial_term_id: TermId::new(0),
        lane: Lane::ZERO,
        session_id: 1,
        stream_id: 1,
        claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
        publication: PublicationMode::Exclusive,
        schedule_capacity: 0,
    })
    .unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let mut subscription = conductor.subscribe(Role::Required).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    let mut out = [0u8; 1024];

    // Frames of 1024 bytes, header included, end exactly at the term end.
    let payload = [7u8; 1024 - 32];
    let mut polled = 0u32;
    for _ in 0..MIN_TERM_LENGTH / 1024 {
        while !matches!(
            publication
                .append(&payload, AppendOptions::default())
                .unwrap(),
            AppendOutcome::Appended { .. }
        ) {
            let _ = conductor.duty_cycle().unwrap();
        }
        while let PollOutcome::Message { .. } = subscription.poll(&mut out).unwrap() {
            subscription.acknowledge();
            polled += 1;
        }
        let _ = conductor.duty_cycle().unwrap();
    }
    assert_eq!(polled, MIN_TERM_LENGTH / 1024);

    // Everything is read, and the term stays quarantined however many duty
    // cycles run.
    for _ in 0..8 {
        let _ = conductor.duty_cycle().unwrap();
    }
    assert_eq!(conductor.quarantined_slots() as u64, MAX_QUARANTINED_SLOTS);

    // The next append moves the loan, and the next cycle cleans the slot.
    while !matches!(
        publication
            .append(&payload, AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ) {}
    let report = conductor.duty_cycle().unwrap();
    assert_eq!((report.quarantined, report.cleaned), (0, 1));
    assert_eq!(conductor.quarantined_slots(), 0);
}

#[test]
fn soak_cli_runs_embedded_mode_and_refuses_missing_duration() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "cli");
    let bin = env!("CARGO_BIN_EXE_karyos-bench");

    let (missing_status, _, _) = run_command_bounded(
        std::process::Command::new(bin).args(["soak", "--mode", "embedded"]),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(missing_status.code(), Some(2), "{missing_status:?}");

    // Overflowing duration must be refused cleanly with exit code 2.
    let (overflow_status, _, overflow_stderr) = run_command_bounded(
        std::process::Command::new(bin).args([
            "soak",
            "--mode",
            "embedded",
            "--duration",
            "10000000000000h",
        ]),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        overflow_status.code(),
        Some(2),
        "{overflow_status:?} stderr={overflow_stderr}"
    );
    assert!(
        overflow_stderr.contains("overflow"),
        "expected overflow error, got: {overflow_stderr}"
    );

    // Library-level huge deadline that overflows Instant must return Err rather than panic.
    let huge_cfg = SoakConfig::new(SoakMode::Embedded, Duration::MAX);
    let huge_err = run(&huge_cfg).unwrap_err();
    assert!(huge_err.contains("overflow"), "{huge_err}");

    // Duration shorter than default 2s warmup must return invalid, never pass.
    let (vacuous_status, vacuous_stdout, _) = run_command_bounded(
        std::process::Command::new(bin).args([
            "soak",
            "--mode",
            "embedded",
            "--duration",
            "1s",
            "--sample-interval",
            "250ms",
        ]),
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(!vacuous_status.success(), "{vacuous_status:?}");
    assert!(
        vacuous_stdout.contains("verdict=invalid"),
        "{vacuous_stdout}"
    );

    let (ok_status, stdout, stderr) = run_command_bounded(
        std::process::Command::new(bin)
            .args([
                "soak",
                "--mode",
                "embedded",
                "--duration",
                "4s",
                "--sample-interval",
                "500ms",
                "--record",
            ])
            .arg(&dir.0),
        Duration::from_secs(15),
    )
    .unwrap();
    assert!(ok_status.success(), "{ok_status:?} stderr={stderr}");
    assert!(stdout.contains("verdict=pass"), "{stdout}");
    let files: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn soak_cli_absolute_watchdog_fires_without_deadlock_when_run_hangs() {
    let guard = hold_process_fds();
    let dir = TempDir::new(&guard, "watchdog");
    let bin = env!("CARGO_BIN_EXE_karyos-bench");

    // Hard deadline = 4 * 100ms = 400ms; watchdog fires at 400ms + 10s = 10.4s.
    // Outer kill-and-wait bound = 16s so a regression cannot hang the test suite.
    let started = Instant::now();
    let (status, stdout, stderr) = run_command_bounded(
        std::process::Command::new(bin)
            .args([
                "soak",
                "--mode",
                "embedded",
                "--duration",
                "100ms",
                "--startup-timeout",
                "100ms",
                "--drain-timeout",
                "100ms",
                "--shutdown-timeout",
                "100ms",
                "--sample-interval",
                "100ms",
                "--record",
            ])
            .arg(&dir.0)
            .env("KARYOS_BENCH_SOAK_TEST_HANG_MS", "30000"),
        Duration::from_secs(16),
    )
    .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(
        status.code(),
        Some(1),
        "expected exit code 1, got {status:?} stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("absolute watchdog fired"),
        "expected watchdog message on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("*.jsonl.partial"),
        "expected incomplete partial hint on stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains("verdict=pass"),
        "watchdog exit must never report pass: {stdout}"
    );
    assert!(
        !stdout.contains("record="),
        "watchdog exit must never report a valid record path: {stdout}"
    );
    let committed: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".jsonl"))
        .collect();
    assert!(
        committed.is_empty(),
        "watchdog kill must never leave a committed .jsonl file: {committed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(15),
        "watchdog took {elapsed:?}, expected within budget plus grace"
    );
}

#[test]
fn diagnostic_monitor_covers_startup_refuses_overwrites_and_retains_earlier_cause() {
    // Clean rings stay at cursor 0 and pass.
    let err_log = karyos_sys::diag::error_log(4, 100).unwrap();
    let loss_rep = karyos_sys::diag::loss_report(4).unwrap();
    let mut diag = DiagnosticMonitor::new(err_log.reader(), loss_rep.reader());
    assert_eq!(diag.error_cursor(), 0);
    assert_eq!(diag.loss_cursor(), 0);
    diag.check().unwrap();
    assert_eq!(diag.error_cursor(), 0);
    assert_eq!(diag.loss_cursor(), 0);
    assert!(diag.latched_verdict().is_none());

    // Error recorded before baseline fails with its exact cause and stays latched
    // even if checked again after a subsequent loss is recorded.
    let mut err_log = karyos_sys::diag::error_log(4, 100).unwrap();
    let mut loss_rep = karyos_sys::diag::loss_report(4).unwrap();
    let _ = err_log
        .report(10, 77, 3, [1, 2], "startup error before baseline")
        .unwrap();
    let mut diag = DiagnosticMonitor::new(err_log.reader(), loss_rep.reader());
    let first_err = diag.check().unwrap_err();
    assert_eq!(first_err.code(), "fail:error_log");
    assert!(
        first_err.detail().contains("startup error before baseline"),
        "{}",
        first_err.detail()
    );
    assert_eq!(diag.error_cursor(), 1);
    let _ = loss_rep
        .record(&karyos_sys::diag::LossRecord {
            time: 20,
            kind: 2,
            reason: 5,
            lane: 0,
            ..karyos_sys::diag::LossRecord::default()
        })
        .unwrap();
    let second_err = diag.check().unwrap_err();
    assert_eq!(
        second_err, first_err,
        "earlier error verdict must retain its exact cause"
    );

    // Outstanding loss recorded before baseline fails with fail:loss_report and
    // retains its cause even if an error is logged later.
    let mut err_log = karyos_sys::diag::error_log(4, 100).unwrap();
    let mut loss_rep = karyos_sys::diag::loss_report(4).unwrap();
    let _ = loss_rep
        .record(&karyos_sys::diag::LossRecord {
            time: 15,
            kind: 4,
            reason: 8,
            lane: 1,
            ..karyos_sys::diag::LossRecord::default()
        })
        .unwrap();
    let mut diag = DiagnosticMonitor::new(err_log.reader(), loss_rep.reader());
    let loss_err = diag.check().unwrap_err();
    assert_eq!(loss_err.code(), "fail:loss_report");
    assert!(
        loss_err.detail().contains("kind 4 reason 8 lane 1"),
        "{}",
        loss_err.detail()
    );
    assert_eq!(diag.loss_cursor(), 1);
    let _ = err_log
        .report(30, 99, 1, [9, 9], "later error after loss")
        .unwrap();
    assert_eq!(diag.check().unwrap_err(), loss_err);

    // Overwritten error history is refused on first check.
    let mut err_log = karyos_sys::diag::error_log(2, 0).unwrap();
    let loss_rep = karyos_sys::diag::loss_report(2).unwrap();
    for key in 0..4u64 {
        let _ = err_log
            .report(key + 1, 11, 2, [key, 0], "overwritten error")
            .unwrap();
    }
    let mut diag = DiagnosticMonitor::new(err_log.reader(), loss_rep.reader());
    let overwrite_err = diag.check().unwrap_err();
    assert_eq!(overwrite_err.code(), "fail:error_log");
    assert!(
        overwrite_err.detail().contains("overwrote 2 records"),
        "{}",
        overwrite_err.detail()
    );

    // Overwritten loss history is refused on first check.
    let err_log = karyos_sys::diag::error_log(2, 0).unwrap();
    let mut loss_rep = karyos_sys::diag::loss_report(2).unwrap();
    for step in 0..4u64 {
        let _ = loss_rep
            .record(&karyos_sys::diag::LossRecord {
                time: step + 1,
                kind: 1,
                reason: 2,
                lane: 0,
                ..karyos_sys::diag::LossRecord::default()
            })
            .unwrap();
    }
    let mut diag = DiagnosticMonitor::new(err_log.reader(), loss_rep.reader());
    let overwrite_loss = diag.check().unwrap_err();
    assert_eq!(overwrite_loss.code(), "fail:loss_report");
    assert!(
        overwrite_loss.detail().contains("overwrote 2 records"),
        "{}",
        overwrite_loss.detail()
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn embedded_soak_refuses_pre_baseline_error_outstanding_loss_and_overwritten_history() {
    let _guard = hold_process_fds();
    let cases = [
        (
            karyos_bench::soak::DiagnosticFault::ErrorBeforeBaseline,
            "fail:error_log",
            "injected startup error before baseline",
        ),
        (
            karyos_bench::soak::DiagnosticFault::LossBeforeBaseline,
            "fail:loss_report",
            "kind 3 reason 9 lane 1",
        ),
        (
            karyos_bench::soak::DiagnosticFault::OverwrittenErrorHistory,
            "fail:error_log",
            "overwrote 2 records",
        ),
    ];

    for (fault, expected_code, expected_substr) in cases {
        let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(3));
        cfg.seed = 31;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(2);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.diagnostic_fault = Some(fault);

        let outcome = run(&cfg).unwrap();
        assert_eq!(
            outcome.verdict.code(),
            expected_code,
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome.verdict.detail().contains(expected_substr),
            "fault={fault:?} detail={}",
            outcome.verdict.detail()
        );
    }
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
#[test]
fn ipc_soak_refuses_pre_baseline_error_and_outstanding_loss() {
    let _guard = hold_process_fds();
    let cases = [
        (
            karyos_bench::soak::DiagnosticFault::ErrorBeforeBaseline,
            "fail:error_log",
            "injected startup error before baseline",
        ),
        (
            karyos_bench::soak::DiagnosticFault::LossBeforeBaseline,
            "fail:loss_report",
            "kind 3 reason 9 lane 1",
        ),
    ];

    for (fault, expected_code, expected_substr) in cases {
        let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_secs(3));
        cfg.seed = 37;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(2);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.diagnostic_fault = Some(fault);

        let outcome = run(&cfg).unwrap();
        assert_eq!(
            outcome.verdict.code(),
            expected_code,
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome.verdict.detail().contains(expected_substr),
            "fault={fault:?} detail={}",
            outcome.verdict.detail()
        );
    }
}

#[test]
fn sampler_clock_gap_and_discontinuity_classify_invalid_before_stalls_while_preserving_real_stalls()
{
    let cfg = MonitorConfig {
        term_length: 64 * 1024,
        sample_interval: Duration::from_secs(1),
        warmup: Duration::from_secs(1),
        rss_slack_bytes: 1024 * 1024,
        required_metrics: all_required_metrics(),
    };
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mon = MonitorState::new(cfg, base).unwrap();

    for mode_prefix in ["", "ipc "] {
        // Sampler monotonic gap (> 3 * sample_interval) beats both pub and sub stalls.
        let err = mon
            .check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix,
                mono_delta: Duration::from_secs(4),
                wall_delta_ms: 4_000,
                pub_idle: Duration::from_secs(4),
                sub_idle: Duration::from_secs(4),
                stall_timeout: Duration::from_secs(2),
                accepted: 10,
                received: 10,
            })
            .unwrap_err();
        assert_eq!(err.code(), "invalid", "prefix={mode_prefix} {err}");

        // Backward wall-clock jump beats subscriber stall.
        let err = mon
            .check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix,
                mono_delta: Duration::from_millis(500),
                wall_delta_ms: -10_000,
                pub_idle: Duration::from_millis(100),
                sub_idle: Duration::from_secs(3),
                stall_timeout: Duration::from_secs(2),
                accepted: 10,
                received: 5,
            })
            .unwrap_err();
        assert_eq!(err.code(), "invalid", "prefix={mode_prefix} {err}");

        // Forward wall-clock divergence (e.g. host suspend) beats publisher stall.
        let err = mon
            .check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix,
                mono_delta: Duration::from_millis(500),
                wall_delta_ms: 20_000,
                pub_idle: Duration::from_secs(3),
                sub_idle: Duration::from_millis(100),
                stall_timeout: Duration::from_secs(2),
                accepted: 10,
                received: 10,
            })
            .unwrap_err();
        assert_eq!(err.code(), "invalid", "prefix={mode_prefix} {err}");

        // Continuous clocks preserve real publisher stalls.
        let err = mon
            .check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix,
                mono_delta: Duration::from_millis(500),
                wall_delta_ms: 500,
                pub_idle: Duration::from_secs(3),
                sub_idle: Duration::from_millis(100),
                stall_timeout: Duration::from_secs(2),
                accepted: 10,
                received: 10,
            })
            .unwrap_err();
        assert_eq!(err.code(), "stall", "prefix={mode_prefix} {err}");
        assert!(
            err.detail().contains("publisher stalled"),
            "{}",
            err.detail()
        );

        // Continuous clocks preserve real subscriber stalls.
        let err = mon
            .check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix,
                mono_delta: Duration::from_millis(500),
                wall_delta_ms: 500,
                pub_idle: Duration::from_millis(100),
                sub_idle: Duration::from_secs(3),
                stall_timeout: Duration::from_secs(2),
                accepted: 100,
                received: 10,
            })
            .unwrap_err();
        assert_eq!(err.code(), "stall", "prefix={mode_prefix} {err}");
        assert!(
            err.detail().contains("subscriber stalled"),
            "{}",
            err.detail()
        );

        // Healthy continuous tick passes.
        mon.check_tick_clocks_and_stalls(&StallCheckInput {
            mode_prefix,
            mono_delta: Duration::from_millis(500),
            wall_delta_ms: 500,
            pub_idle: Duration::from_millis(100),
            sub_idle: Duration::from_millis(100),
            stall_timeout: Duration::from_secs(2),
            accepted: 100,
            received: 100,
        })
        .unwrap();
    }
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
#[test]
fn ipc_child_exits_promptly_on_parent_stdin_eof_after_stop_without_release() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use karyos_bench::soak::SoakIdle;
    use karyos_bench::soak::ipc::{ChildGuard, PrivateDir};
    use karyos_client::OfferOutcome;
    use karyos_driver::{DriverConfig, EmbeddedDriver, IpcConfig, StreamConfig, SystemClock};
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{LogBufferConfig, LossPolicy, PublicationMode};
    use karyos_sys::sizing::{DEFAULT_MTU, TermLength};
    use karyos_sys::term::TermId;

    let _guard = hold_process_fds();
    let private_dir = PrivateDir::create().unwrap();
    let ipc_cfg = IpcConfig {
        dir: private_dir.path().to_path_buf(),
        max_pending_hellos: 4,
        hello_timeout: 5_000_000_000,
        max_outbound_per_client: 16,
        fetch_deadline: 5_000_000_000,
        max_exports_per_client: 4,
        max_fetches_per_client: 4,
        max_regions_per_fetch: 4,
        max_fetch_bytes: 1 << 30,
        max_tools: karyos_driver::DEFAULT_MAX_TOOLS,
        client_send_buffer: None,
    };
    let sconfig = StreamConfig {
        buffer: LogBufferConfig {
            term_length: TermLength::try_new(64 * 1024).unwrap(),
            spare_slots: 6,
            max_subscribers: 2,
            mtu: DEFAULT_MTU,
            max_reserved: (64 * 1024) / 8,
            initial_term_id: TermId::new(7),
            lane: Lane::ZERO,
            session_id: 1,
            stream_id: 1,
            claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
            publication: PublicationMode::Exclusive,
            schedule_capacity: 0,
        },
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    };

    let mut driver = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        ipc_cfg,
        Box::new(SystemClock::new()),
    )
    .unwrap();
    let handle = driver.add_stream(sconfig).unwrap();
    let mut publication = driver.publication(handle).unwrap();
    let duty_stop = Arc::new(AtomicBool::new(false));
    let duty_stop_bg = Arc::clone(&duty_stop);
    let duty = std::thread::spawn(move || {
        while !duty_stop_bg.load(Ordering::Acquire) {
            let _ = driver.do_work();
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    // Give drain_timeout = 30s so a hang in drain would easily exceed our 3s bound.
    let mut child = ChildGuard::spawn(
        private_dir.path(),
        1,
        Duration::from_secs(30),
        Duration::from_secs(10),
        SoakIdle::YieldThenSleep,
        None,
        None,
    )
    .unwrap();

    let mut payload = Vec::new();
    let _ = fill_payload(1, 0, &mut payload);
    let connect_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < connect_deadline {
        if matches!(
            publication.offer(&payload),
            Ok(OfferOutcome::Accepted { .. })
        ) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    while Instant::now() < connect_deadline
        && child.progress().received.load(Ordering::Acquire) == 0
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        child.progress().received.load(Ordering::Acquire) >= 1,
        "child never received first message"
    );

    // Request drain to an unreachable count, then close parent stdin without release.
    child.request_drain(1_000_000);
    let started = Instant::now();
    let status = child
        .close_stdin_and_wait_exit(Duration::from_secs(3))
        .unwrap();
    let elapsed = started.elapsed();

    drop(publication);
    duty_stop.store(true, Ordering::Release);
    let _ = duty.join();

    assert!(
        !status.success(),
        "expected nonzero exit on parent EOF during drain, got {status:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "child took {elapsed:?} to exit on stdin EOF after stop"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn ipc_private_dir_watchdog_cleanup_removes_only_registered_dirs() {
    use karyos_bench::soak::ipc::{PrivateDir, cleanup_active_private_dirs};

    let guard = hold_process_fds();
    let unrelated = TempDir::new(&guard, "unrelated-watchdog-sibling");
    let private_dir = PrivateDir::create().unwrap();
    let private_path = private_dir.path().to_path_buf();

    assert!(private_path.exists());
    assert!(unrelated.0.exists());

    cleanup_active_private_dirs();

    assert!(
        !private_path.exists(),
        "registered private dir should be removed by watchdog cleanup"
    );
    assert!(
        unrelated.0.exists(),
        "unrelated directory must never be touched by watchdog cleanup"
    );
}

#[test]
fn phase_clock_allows_long_drain_with_bounded_ticks_and_rejects_gaps_and_wall_jumps() {
    let cfg = MonitorConfig {
        term_length: 64 * 1024,
        sample_interval: Duration::from_millis(500),
        warmup: Duration::from_millis(500),
        rss_slack_bytes: 1024 * 1024,
        required_metrics: all_required_metrics(),
    };
    let base = synthetic_snapshot(100, 100, 10, 0, 1024, 1024);
    let mon = MonitorState::new(cfg, base).unwrap();

    // Legitimately long 20s drain with 50ms ticks passes without artificial
    // traffic progress even though total drain >> triple_interval (2s).
    let mono0 = Instant::now();
    let wall0 = SystemTime::now();
    let mut clock = PhaseClock::new(mono0, wall0);
    for step in 1..=400u64 {
        let elapsed = Duration::from_millis(step * 50);
        clock
            .check_at(&mon, mono0 + elapsed, wall0 + elapsed)
            .unwrap();
    }

    // Host pause crossing publish_end (mono gap > triple_interval) invalidates.
    let mut clock = PhaseClock::new(mono0, wall0);
    let err = clock
        .check_at(
            &mon,
            mono0 + Duration::from_secs(3),
            wall0 + Duration::from_secs(3),
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid");

    // Forward wall-clock jump crossing publish_end invalidates.
    let mut clock = PhaseClock::new(mono0, wall0);
    let err = clock
        .check_at(
            &mon,
            mono0 + Duration::from_millis(200),
            wall0 + Duration::from_secs(10),
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid");

    // Backward wall-clock jump crossing publish_end invalidates.
    let mut clock = PhaseClock::new(mono0, wall0);
    let err = clock
        .check_at(
            &mon,
            mono0 + Duration::from_millis(200),
            wall0 - Duration::from_secs(6),
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid");

    // Monotonic gap mid-way through a legitimately long drain invalidates.
    let mut clock = PhaseClock::new(mono0, wall0);
    for step in 1..=100u64 {
        let elapsed = Duration::from_millis(step * 50);
        clock
            .check_at(&mon, mono0 + elapsed, wall0 + elapsed)
            .unwrap();
    }
    let after_5s = Duration::from_secs(5);
    let err = clock
        .check_at(
            &mon,
            mono0 + after_5s + Duration::from_secs(3),
            wall0 + after_5s + Duration::from_secs(3),
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid");

    // Wall-clock disagreement mid-way through a legitimately long drain invalidates.
    let mut clock = PhaseClock::new(mono0, wall0);
    for step in 1..=100u64 {
        let elapsed = Duration::from_millis(step * 50);
        clock
            .check_at(&mon, mono0 + elapsed, wall0 + elapsed)
            .unwrap();
    }
    let err = clock
        .check_at(
            &mon,
            mono0 + after_5s + Duration::from_millis(50),
            wall0 + after_5s + Duration::from_secs(12),
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid");
}

#[cfg(feature = "test-hooks")]
#[test]
fn embedded_soak_refuses_clock_faults_across_publish_end_drain_and_shutdown_without_masking_failures()
 {
    let guard = hold_process_fds();
    let cases = [
        (
            "pub-end-gap",
            karyos_bench::soak::ClockFault::GapCrossingPublishEnd,
            "approximate",
        ),
        (
            "drain-gap",
            karyos_bench::soak::ClockFault::GapDuringDrain,
            "approximate",
        ),
        (
            "drain-wall",
            karyos_bench::soak::ClockFault::WallJumpDuringDrain,
            "approximate",
        ),
        (
            "shutdown-gap",
            karyos_bench::soak::ClockFault::GapDuringShutdown,
            "coherent",
        ),
        (
            "shutdown-wall",
            karyos_bench::soak::ClockFault::WallJumpDuringShutdown,
            "coherent",
        ),
    ];

    for (tag, fault, expected_totals) in cases {
        let dir = TempDir::new(&guard, &format!("clock-{tag}"));
        let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_millis(1200));
        cfg.seed = 43;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(3);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.record_dir = Some(dir.0.clone());
        cfg.clock_fault = Some(fault);

        let outcome = run_with_enough_samples(&cfg);
        assert_eq!(
            outcome.verdict.code(),
            "invalid",
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome
                .verdict
                .detail()
                .starts_with(clock_fault_text(fault)),
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(!outcome.verdict.is_pass());
        let record_path = outcome.record_path.expect("committed invalid record");
        let content = std::fs::read_to_string(&record_path).unwrap();
        let last = content.lines().last().unwrap_or("");
        assert!(last.contains("\"verdict\":\"invalid\""), "{last}");
        assert!(
            last.contains(&format!("\"totals\":\"{expected_totals}\"")),
            "fault={fault:?} summary={last}"
        );
    }

    // Existing oracle failure must not be masked by a shutdown clock fault.
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(3));
    cfg.seed = 100;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.clock_fault = Some(karyos_bench::soak::ClockFault::WallJumpDuringShutdown);

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "{}",
        outcome.verdict
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn embedded_soak_refuses_teardown_diagnostics_after_final_writer_stops() {
    let guard = hold_process_fds();
    let cases = [
        (
            "teardown-err",
            karyos_bench::soak::DiagnosticFault::ErrorDuringTeardown,
            "fail:error_log",
            "injected teardown error during shutdown",
        ),
        (
            "teardown-loss",
            karyos_bench::soak::DiagnosticFault::LossDuringTeardown,
            "fail:loss_report",
            "kind 5 reason 11 lane 2",
        ),
    ];

    for (tag, fault, expected_code, expected_substr) in cases {
        let dir = TempDir::new(&guard, tag);
        let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_millis(1200));
        cfg.seed = 47;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(3);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.record_dir = Some(dir.0.clone());
        cfg.diagnostic_fault = Some(fault);

        let outcome = run_with_enough_samples(&cfg);
        assert_eq!(
            outcome.verdict.code(),
            expected_code,
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome.verdict.detail().contains(expected_substr),
            "fault={fault:?} detail={}",
            outcome.verdict.detail()
        );
        let record_path = outcome.record_path.expect("committed failure record");
        let content = std::fs::read_to_string(&record_path).unwrap();
        let last = content.lines().last().unwrap_or("");
        assert!(
            last.contains(&format!("\"verdict\":\"{expected_code}\"")),
            "{last}"
        );
        assert!(
            last.contains("\"totals\":\"coherent\""),
            "teardown fault after drain must preserve coherent totals: {last}"
        );
        assert!(!last.contains("\"verdict\":\"pass\""), "{last}");
    }
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
#[test]
fn ipc_soak_refuses_clock_faults_and_teardown_diagnostics_without_masking_failures() {
    let guard = hold_process_fds();
    let clock_cases = [
        (
            "ipc-pub-end-gap",
            karyos_bench::soak::ClockFault::GapCrossingPublishEnd,
            "approximate",
        ),
        (
            "ipc-drain-gap",
            karyos_bench::soak::ClockFault::GapDuringDrain,
            "approximate",
        ),
        (
            "ipc-drain-wall",
            karyos_bench::soak::ClockFault::WallJumpDuringDrain,
            "approximate",
        ),
        (
            "ipc-shutdown-wall",
            karyos_bench::soak::ClockFault::WallJumpDuringShutdown,
            "coherent",
        ),
    ];

    for (tag, fault, expected_totals) in clock_cases {
        let dir = TempDir::new(&guard, tag);
        let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_millis(1200));
        cfg.seed = 53;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(3);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.record_dir = Some(dir.0.clone());
        cfg.clock_fault = Some(fault);

        let outcome = run_with_enough_samples(&cfg);
        assert_eq!(
            outcome.verdict.code(),
            "invalid",
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome
                .verdict
                .detail()
                .starts_with(clock_fault_text(fault)),
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        let record_path = outcome.record_path.expect("committed invalid record");
        let content = std::fs::read_to_string(&record_path).unwrap();
        let last = content.lines().last().unwrap_or("");
        assert!(last.contains("\"verdict\":\"invalid\""), "{last}");
        assert!(
            last.contains(&format!("\"totals\":\"{expected_totals}\"")),
            "fault={fault:?} summary={last}"
        );
    }

    let diag_cases = [
        (
            "ipc-teardown-err",
            karyos_bench::soak::DiagnosticFault::ErrorDuringTeardown,
            "fail:error_log",
            "injected teardown error during shutdown",
        ),
        (
            "ipc-teardown-loss",
            karyos_bench::soak::DiagnosticFault::LossDuringTeardown,
            "fail:loss_report",
            "kind 5 reason 11 lane 2",
        ),
    ];

    for (tag, fault, expected_code, expected_substr) in diag_cases {
        let dir = TempDir::new(&guard, tag);
        let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_millis(1200));
        cfg.seed = 59;
        cfg.sample_interval = Duration::from_millis(250);
        cfg.warmup = Some(Duration::from_millis(250));
        cfg.startup_timeout = Duration::from_secs(3);
        cfg.stall_timeout = Duration::from_secs(3);
        cfg.drain_timeout = Duration::from_secs(2);
        cfg.shutdown_timeout = Duration::from_secs(2);
        cfg.record_dir = Some(dir.0.clone());
        cfg.diagnostic_fault = Some(fault);

        let outcome = run_with_enough_samples(&cfg);
        assert_eq!(
            outcome.verdict.code(),
            expected_code,
            "fault={fault:?} verdict={}",
            outcome.verdict
        );
        assert!(
            outcome.verdict.detail().contains(expected_substr),
            "fault={fault:?} detail={}",
            outcome.verdict.detail()
        );
        let record_path = outcome.record_path.expect("committed failure record");
        let content = std::fs::read_to_string(&record_path).unwrap();
        let last = content.lines().last().unwrap_or("");
        assert!(
            last.contains(&format!("\"verdict\":\"{expected_code}\"")),
            "{last}"
        );
        assert!(last.contains("\"totals\":\"coherent\""), "{last}");
        assert!(!last.contains("\"verdict\":\"pass\""), "{last}");
    }

    // Existing oracle failure must not be masked by a shutdown clock fault.
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, Duration::from_secs(3));
    cfg.seed = 200;
    cfg.subscriber_seed_override = Some(find_same_length_other_seed(cfg.seed));
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.startup_timeout = Duration::from_secs(3);
    cfg.stall_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);
    cfg.shutdown_timeout = Duration::from_secs(2);
    cfg.clock_fault = Some(karyos_bench::soak::ClockFault::WallJumpDuringShutdown);

    let outcome = run(&cfg).unwrap();
    assert_eq!(
        outcome.verdict.code(),
        "fail:oracle_checksum",
        "{}",
        outcome.verdict
    );
}
