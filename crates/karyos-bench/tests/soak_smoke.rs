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
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Serializes tests in this binary that sample or modify process-wide file descriptors.
static PROCESS_FD_LOCK: Mutex<()> = Mutex::new(());

use karyos_bench::soak::monitor::{
    BASELINE_COUNTERS, CounterCell, CounterSnapshot, FinalTotals, LOANS_OUTSTANDING, MonitorConfig,
    MonitorState, SampleInput, Verdict, ZERO_COUNTERS, validate_final_totals,
};
use karyos_bench::soak::oracle::{
    HEADER_BYTES, INITIAL_DIGEST, Oracle, OracleFailure, fill_payload,
};
use karyos_bench::soak::record::{RecordWriter, json_string};
use karyos_bench::soak::resources::{ProcessResources, RequiredResourceMetrics, parse_proc_status};
use karyos_bench::soak::{
    SoakConfig, SoakMode, next_coherent_positions_epoch, parse_duration, run,
    wait_for_positions_flush_with,
};
use karyos_driver::counters::{TYPE_EVENTS, TYPE_GAUGE, TYPE_POSITION, TYPE_TIMESTAMP};

#[cfg(feature = "alloc-count")]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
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

/// Smoke wall-clock budget per mode from the functional soak design (10 s).
const SMOKE_WALL_BUDGET: Duration = Duration::from_secs(10);

/// Active delivery window inside [`SMOKE_WALL_BUDGET`].
///
/// Smoke asserts at least 100k messages and 8 term rotations inside the
/// unchanged 10 s wall-clock budget without imposing a throughput target on
/// unoptimized debug builds. A 4 s delivery window implicitly assumed
/// 25k msg/s and failed on contended Linux debug IPC at 84,542 messages with
/// zero integrity errors. Giving delivery 7 s lowers the implicit floor to
/// about 14.3k msg/s while retaining 3 s for setup, drain, position flush and
/// shutdown inside the 10 s wall cap, with no retries.
const SMOKE_DELIVERY_DURATION: Duration = Duration::from_secs(7);

/// Minimum accepted messages required by each smoke leg.
const SMOKE_MIN_MESSAGES: u64 = 100_000;

/// Minimum estimated term rotations required by each smoke leg.
const SMOKE_MIN_TERM_ROTATIONS: u64 = 8;

#[test]
fn embedded_soak_smoke_verifies_delivery_drain_fragmentation_and_term_reuse() {
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("embedded");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, SMOKE_DELIVERY_DURATION);
    cfg.seed = 42;
    cfg.sample_interval = Duration::from_millis(500);
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.warmup = Some(Duration::from_millis(500));
    cfg.record_dir = Some(dir.0.clone());

    let started = Instant::now();
    let outcome = run(&cfg).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(outcome.verdict, Verdict::Pass, "{}", outcome.verdict);
    assert!(
        elapsed <= SMOKE_WALL_BUDGET,
        "smoke leg took {elapsed:?} above 10s budget"
    );
    assert!(
        outcome.accepted >= SMOKE_MIN_MESSAGES,
        "expected at least 100k messages got {}",
        outcome.accepted
    );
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("ipc");
    let mut cfg = SoakConfig::new(SoakMode::IpcProcess, SMOKE_DELIVERY_DURATION);
    cfg.seed = 7;
    cfg.sample_interval = Duration::from_millis(500);
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.warmup = Some(Duration::from_millis(500));
    cfg.record_dir = Some(dir.0.clone());

    let started = Instant::now();
    let result = run(&cfg);
    if !cfg!(target_os = "linux") {
        let err = result.unwrap_err();
        assert!(err.contains("Linux only"), "{err}");
        return;
    }

    let outcome = result.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(outcome.verdict, Verdict::Pass, "{}", outcome.verdict);
    assert!(
        elapsed <= SMOKE_WALL_BUDGET,
        "ipc smoke leg took {elapsed:?} above 10s budget"
    );
    assert!(
        outcome.accepted >= SMOKE_MIN_MESSAGES,
        "expected at least 100k messages got {}",
        outcome.accepted
    );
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("stalled-embedded");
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let dir = TempDir::new("collision");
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
    let sync_dir = TempDir::new("sync-fail");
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

#[cfg(feature = "test-hooks")]
#[test]
fn injected_record_sync_failure_prevents_pass_and_hides_incomplete_path_from_record_path() {
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("e2e-sync-fail");
    let mut cfg = SoakConfig::new(SoakMode::Embedded, Duration::from_secs(2));
    cfg.seed = 17;
    cfg.sample_interval = Duration::from_millis(250);
    cfg.warmup = Some(Duration::from_millis(250));
    cfg.stall_timeout = Duration::from_secs(5);
    cfg.record_dir = Some(dir.0.clone());
    cfg.fail_record_sync = true;

    let outcome = run(&cfg).unwrap();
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
fn soak_cli_runs_embedded_mode_and_refuses_missing_duration() {
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("cli");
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
                "3s",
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
    let _guard = PROCESS_FD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("watchdog");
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
