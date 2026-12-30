// SPDX-License-Identifier: Apache-2.0

//! Bounded functional soak harness for embedded messaging and Linux IPC
//! between processes (karyos#1470).
//!
//! # Modes
//!
//! - `embedded` (all platforms): runs an embedded driver, one exclusive
//!   publisher thread and one required subscriber thread in a single process.
//! - `ipc-process` (Linux only): runs an IPC driver and exclusive publisher in
//!   the parent process and spawns a re-executed child process as the required
//!   subscriber over a private `0700` admission directory. Non-Linux hosts
//!   refuse this mode with an explicit error.
//!
//! # Operational usage
//!
//! Every soak run requires an explicit `--duration` (`ms`, `s`, `m` or `h`).
//! Pass `--record <dir>` to write a JSONL evidence file containing one header
//! line (full effective configuration including warmup and deadlines),
//! periodic sample lines and one final summary line:
//!
//! ```text
//! karyos-bench soak --mode embedded --duration 10m --seed 1 --record ./soak-evidence
//! karyos-bench soak --mode ipc-process --duration 1h --seed 1 --rate 100000 --term-length 1048576 --record ./soak-evidence
//! ```
//!
//! For long ladder runs (24 h to 72 h), set `--rate` or a larger
//! `--term-length` so an unpaced 64 KiB stream does not approach the `2^31`
//! term count limit. Fault injection hooks exist only under
//! `cfg(feature = "test-hooks")` and are refused in release builds.
//!
//! # Sample and summary semantics
//!
//! - Periodic `"type":"sample"` rows record approximate live progress counters
//!   read adjacently near one sample instant before counter and process
//!   sampling. Those fields are independent atomic reads and are not
//!   cross-comparable within a row: in `embedded` mode the subscriber publishes
//!   live counts per poll batch (up to 64 messages), and in `ipc-process` mode
//!   the child process reports progress every 100 ms.
//! - The terminal `"type":"summary"` row records `"totals":"coherent"` only
//!   when both publisher and subscriber counts, bytes and digests come from
//!   the workers' exact post-drain final reports (required for
//!   `"verdict":"pass"`). When a failed or timed-out run falls back to live
//!   atomics, `"totals":"approximate"` is recorded instead.
//!
//! # Evidence validity
//!
//! - Evidence is staged in a new same-directory `*.jsonl.partial` file while
//!   the run executes. Publication with verified parent directory identity,
//!   file identity and directory sync is supported on Linux and macOS;
//!   unsupported targets fail closed before creating any final link.
//! - On Linux and macOS the writer binds the output directory identity by
//!   device, inode and directory file type when the staging file is created.
//!   At commit time the writer writes and flushes the terminal
//!   `"type":"summary"` line, syncs file contents via `sync_data`, opens the
//!   output directory explicitly, verifies both the opened directory handle
//!   and directory path still match the created directory identity (never
//!   following a leaf symlink while allowing stable ancestor symlinks such as
//!   `/var` on macOS), verifies `*.jsonl.partial` still matches the open
//!   staged file by device and inode (never file length and never following
//!   symlinks), links a non-overwriting `*.jsonl` name via `hard_link`,
//!   rechecks directory and linked `*.jsonl` identity, syncs the output
//!   directory via `sync_all` while retaining `*.jsonl.partial`, rechecks
//!   directory and linked `*.jsonl` identity after sync, and only then
//!   verifies directory and `*.jsonl.partial` identity around best-effort
//!   removal.
//! - Publication success is separate from best-effort partial cleanup: if the
//!   process crashes after `hard_link` and before `*.jsonl.partial` is
//!   unlinked (before or after directory `sync_all`), or if partial removal
//!   fails or is skipped because the staged path changed while the directory
//!   and published link remained valid, both `*.jsonl` and `*.jsonl.partial`
//!   may remain on disk. When publication succeeds, the published `*.jsonl` is
//!   complete while `*.jsonl.partial` is an uncleaned staging name. Conversely,
//!   a crash after `hard_link` and before directory `sync_all` completes leaves
//!   survival of `*.jsonl` dependent on the filesystem; on non-crash directory
//!   sync failure the writer rolls back only its own newly created link in a
//!   verified parent directory (verified by device and inode, never deleting a
//!   replacement or unrelated entry and never following symlinks) and keeps
//!   `*.jsonl.partial` as incomplete diagnostic evidence. If parent directory
//!   or file identity cannot be established at any required point, publication
//!   refuses success and preserves staging including any unresolved partial or
//!   final link rather than unlinking from an unverified replacement.
//! - `sync_data` and `sync_all` only request OS-level flushes and do not
//!   guarantee crash durability across volatile write caches, power loss,
//!   filesystem bugs or storage faults. Parent directories created externally
//!   or via `create_dir_all` are not individually synced.
//! - Caller precondition: the run output directory and its ancestors must be a
//!   stable, trusted, private directory controlled by the harness except for
//!   cooperative filename collisions between sibling runs. Stably observable
//!   parent directory and file identity changes are detected across the
//!   verification points, but full adversarial concurrent races and ABA swaps
//!   between checks cannot be prevented by standard library path operations.
//! - A `*.jsonl.partial` file without a matching published `*.jsonl` (left
//!   after an absolute CLI watchdog kill, host crash, or failed sync/commit)
//!   is incomplete evidence and is never a valid pass.
//! - A published summary file (or leftover staging link) can never override a
//!   nonzero run result or turn a non-pass verdict into a pass. Only
//!   `"verdict":"pass"` in a published `*.jsonl` file's `"type":"summary"`
//!   line paired with a passing run exit status is a passing result.
//!   `"invalid"`, `"timeout"`, `"stall"` and `"fail:*"` are never passes.
//! - A pass needs at least two samples and at least two post-warmup readings of
//!   each required resource metric per process; anything shorter is
//!   `"invalid"` because growth cannot be observed from one reading.
//! - Inspect `"sample_semantics"`, `"totals"`, `"unavailable_metrics"`,
//!   `"build_info"`, `"alloc_count_build"`, `"covers"` and `"does_not_cover"`
//!   alongside the verdict; functional soak evidence is separate from hardware
//!   performance qualification.

#[cfg(target_os = "linux")]
pub mod ipc;
pub mod monitor;
pub mod oracle;
pub mod record;
pub mod resources;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use karyos::{Client, Context, IdleStrategy, MessageLimit, OfferError, StreamId};
use karyos_driver::{DriverConfig, EmbeddedDriver, StreamConfig};
use karyos_sys::counters::CountersReader;
#[cfg(feature = "test-hooks")]
use karyos_sys::diag::{ErrorLogReader, LossReportReader};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, LossPolicy, PublicationMode};
use karyos_sys::sizing::{DEFAULT_MTU, TermLength};
use karyos_sys::term::TermId;

use crate::env::Labels;

use self::monitor::{
    ClientStats, CounterSnapshot, DiagnosticMonitor, FinalTotals, MonitorConfig, MonitorState,
    PhaseClock, ResourceSummary, SampleInput, StallCheckInput, Verdict, signed_wall_delta_ms,
    validate_final_totals,
};
use self::oracle::{INITIAL_DIGEST, MAX_FRAGMENTED_BYTES, Oracle, advance_digest, fill_payload};
use self::record::{
    HeaderRecord, RecordWriter, SampleRecord, SummaryRecord, TOTALS_APPROXIMATE, TOTALS_COHERENT,
};
use self::resources::{RequiredResourceMetrics, sample_process, unavailable_platform_metrics};

/// Default stream term length in bytes (64 KiB for frequent term rotation).
pub const DEFAULT_TERM_LENGTH: u32 = 64 * 1024;

/// Default startup timeout waiting for first delivery.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default progress stall timeout.
pub const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Default drain timeout after the publisher stops.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Default shutdown timeout for threads and child cleanup.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Default monitoring and resource sample interval.
pub const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_secs(10);

/// Default provisional post-warmup RSS slack bound (32 MiB).
pub const DEFAULT_RSS_SLACK_BYTES: u64 = 32 * 1024 * 1024;

/// Execution mode for a functional soak run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoakMode {
    /// Single process with embedded driver, publisher and subscriber threads.
    Embedded,
    /// Two processes on Linux with an IPC driver in parent and remote child subscriber.
    IpcProcess,
}

impl SoakMode {
    /// Parses a CLI mode string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "embedded" => Some(Self::Embedded),
            "ipc-process" => Some(Self::IpcProcess),
            _ => None,
        }
    }

    /// Canonical CLI name of the mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::IpcProcess => "ipc-process",
        }
    }
}

impl fmt::Display for SoakMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Idle strategy used by soak loops and clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SoakIdle {
    /// Yield 64 times then sleep 1 ms.
    #[default]
    YieldThenSleep,
    /// Yield on every idle turn.
    Yield,
    /// Spin without yielding.
    BusySpin,
    /// Sleep 1 ms on every idle turn.
    Sleep,
}

impl SoakIdle {
    /// Parses a CLI idle strategy name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "yield-then-sleep" => Some(Self::YieldThenSleep),
            "yield" => Some(Self::Yield),
            "busy-spin" => Some(Self::BusySpin),
            "sleep" => Some(Self::Sleep),
            _ => None,
        }
    }

    /// Canonical name recorded in evidence files.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::YieldThenSleep => "yield-then-sleep",
            Self::Yield => "yield",
            Self::BusySpin => "busy-spin",
            Self::Sleep => "sleep",
        }
    }

    /// Converts into `karyos::IdleStrategy`.
    #[must_use]
    pub const fn into_client_idle(self) -> IdleStrategy {
        match self {
            Self::YieldThenSleep => IdleStrategy::YieldThenSleep,
            Self::Yield => IdleStrategy::Yield,
            Self::BusySpin => IdleStrategy::BusySpin,
            Self::Sleep => IdleStrategy::Sleep(Duration::from_millis(1)),
        }
    }
}

/// Applies one idle turn for `strategy`, advancing `count`.
pub(crate) fn apply_idle(strategy: SoakIdle, count: &mut u32) {
    match strategy {
        SoakIdle::BusySpin => core::hint::spin_loop(),
        SoakIdle::Yield => thread::yield_now(),
        SoakIdle::Sleep => thread::sleep(Duration::from_millis(1)),
        SoakIdle::YieldThenSleep => {
            if *count < 64 {
                thread::yield_now();
                *count = count.saturating_add(1);
            } else {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// Test-only diagnostic fault injected in [`run`].
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticFault {
    /// Record an error in the error log before baseline.
    ErrorBeforeBaseline,
    /// Record an outstanding loss in the loss report before baseline.
    LossBeforeBaseline,
    /// Fill and overwrite the error log before baseline.
    OverwrittenErrorHistory,
    /// Record an error in the error log during final driver teardown after
    /// `check_end` and handle release.
    ErrorDuringTeardown,
    /// Record an outstanding loss in the loss report during final driver
    /// teardown after `check_end` and handle release.
    LossDuringTeardown,
}

/// Test-only clock fault injected at a post-active phase boundary in [`run`].
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockFault {
    /// Inject a monotonic gap crossing `publish_end` right after the active
    /// loop exits.
    GapCrossingPublishEnd,
    /// Inject a monotonic gap during subscriber drain before `check_end`.
    GapDuringDrain,
    /// Inject a wall-clock jump during subscriber drain before `check_end`.
    WallJumpDuringDrain,
    /// Inject a monotonic gap during final shutdown before final verdict.
    GapDuringShutdown,
    /// Inject a wall-clock jump during final shutdown before final verdict.
    WallJumpDuringShutdown,
}

/// Configuration for one functional soak run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoakConfig {
    /// Embedded or Linux IPC process mode.
    pub mode: SoakMode,
    /// Mandatory bounded publish duration.
    pub duration: Duration,
    /// Deterministic workload seed.
    pub seed: u64,
    /// Stream term length in bytes.
    pub term_length: u32,
    /// Optional open-loop target rate in messages per second.
    pub target_rate: Option<u64>,
    /// Idle strategy for worker loops and clients.
    pub idle: SoakIdle,
    /// Startup deadline waiting for first delivery.
    pub startup_timeout: Duration,
    /// Progress stall deadline.
    pub stall_timeout: Duration,
    /// Drain deadline after publishing ends.
    pub drain_timeout: Duration,
    /// Shutdown deadline for threads and child reaping.
    pub shutdown_timeout: Duration,
    /// Monitoring and resource sampling interval.
    pub sample_interval: Duration,
    /// Optional warmup override (defaults to 10 percent of duration, at least 2 s).
    pub warmup: Option<Duration>,
    /// Maximum allowed post-warmup RSS median growth in bytes.
    pub rss_slack_bytes: u64,
    /// Optional directory where JSONL evidence is written.
    pub record_dir: Option<PathBuf>,
    /// Test-only fault hook that stops subscriber polling after N messages.
    #[cfg(feature = "test-hooks")]
    pub stall_subscriber_after: Option<u64>,
    /// Test-only fault hook that overrides the subscriber oracle seed.
    #[cfg(feature = "test-hooks")]
    pub subscriber_seed_override: Option<u64>,
    /// Test-only fault hook that injects a file sync failure when committing evidence.
    #[cfg(feature = "test-hooks")]
    pub fail_record_sync: bool,
    /// Test-only fault hook that injects a directory open failure when committing evidence.
    #[cfg(feature = "test-hooks")]
    pub fail_record_dir_open: bool,
    /// Test-only fault hook that injects a directory sync failure when committing evidence.
    #[cfg(feature = "test-hooks")]
    pub fail_record_dir_sync: bool,
    /// Test-only fault hook that injects a diagnostic record before baseline
    /// or during final teardown.
    #[cfg(feature = "test-hooks")]
    pub diagnostic_fault: Option<DiagnosticFault>,
    /// Test-only fault hook that injects a clock gap or wall-clock jump at a
    /// post-active phase boundary.
    #[cfg(feature = "test-hooks")]
    pub clock_fault: Option<ClockFault>,
    /// Test-only hook that ends the run on the padding of a term (karyos#1548).
    ///
    /// The publisher accepts exactly this many messages. Once a poll of the
    /// drained subscriber has found nothing, it offers one more, which must
    /// not fit in the term. The subscriber looks for its drain target only
    /// after that.
    #[cfg(feature = "test-hooks")]
    pub pad_end_after: Option<u64>,
}

impl SoakConfig {
    /// Creates a configuration with standard defaults for `mode` and `duration`.
    #[must_use]
    pub fn new(mode: SoakMode, duration: Duration) -> Self {
        Self {
            mode,
            duration,
            seed: 1,
            term_length: DEFAULT_TERM_LENGTH,
            target_rate: None,
            idle: SoakIdle::YieldThenSleep,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            stall_timeout: DEFAULT_STALL_TIMEOUT,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            sample_interval: DEFAULT_SAMPLE_INTERVAL,
            warmup: None,
            rss_slack_bytes: DEFAULT_RSS_SLACK_BYTES,
            record_dir: None,
            #[cfg(feature = "test-hooks")]
            stall_subscriber_after: None,
            #[cfg(feature = "test-hooks")]
            subscriber_seed_override: None,
            #[cfg(feature = "test-hooks")]
            fail_record_sync: false,
            #[cfg(feature = "test-hooks")]
            fail_record_dir_open: false,
            #[cfg(feature = "test-hooks")]
            fail_record_dir_sync: false,
            #[cfg(feature = "test-hooks")]
            diagnostic_fault: None,
            #[cfg(feature = "test-hooks")]
            clock_fault: None,
            #[cfg(feature = "test-hooks")]
            pad_end_after: None,
        }
    }

    /// Effective warmup duration before resource gates activate.
    #[must_use]
    pub fn effective_warmup(&self) -> Duration {
        self.warmup
            .unwrap_or_else(|| (self.duration / 10).max(Duration::from_secs(2)))
    }

    /// Hard total runtime bound (`startup_timeout + duration + drain_timeout + shutdown_timeout`).
    #[must_use]
    pub fn hard_deadline(&self) -> Duration {
        self.startup_timeout
            .saturating_add(self.duration)
            .saturating_add(self.drain_timeout)
            .saturating_add(self.shutdown_timeout)
    }

    #[cfg(any(feature = "test-hooks", target_os = "linux"))]
    fn stall_after(&self) -> Option<u64> {
        #[cfg(feature = "test-hooks")]
        {
            self.stall_subscriber_after
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            None
        }
    }

    fn pad_end_after(&self) -> Option<u64> {
        #[cfg(feature = "test-hooks")]
        {
            self.pad_end_after
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            None
        }
    }

    fn effective_subscriber_seed(&self) -> u64 {
        #[cfg(feature = "test-hooks")]
        {
            self.subscriber_seed_override.unwrap_or(self.seed)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            self.seed
        }
    }
}

/// Final outcome of a functional soak run.
#[derive(Debug, Clone)]
pub struct SoakOutcome {
    /// Final verdict.
    pub verdict: Verdict,
    /// Achieved run duration in seconds.
    pub achieved_duration_secs: f64,
    /// Total accepted messages.
    pub accepted: u64,
    /// Total verified received messages.
    pub received: u64,
    /// Total accepted bytes.
    pub bytes_accepted: u64,
    /// Total verified received bytes.
    pub bytes_received: u64,
    /// Total verified fragmented messages.
    pub fragmented_received: u64,
    /// Publisher rolling digest.
    pub publisher_digest: u64,
    /// Subscriber rolling digest.
    pub subscriber_digest: u64,
    /// Cumulative `BackPressured` offer retries.
    pub back_pressured: u64,
    /// Cumulative `AdminAction` offer retries.
    pub admin_action: u64,
    /// Cumulative `NotConnected` offer retries.
    pub not_connected: u64,
    /// Advance of `stream floor` in bytes.
    pub stream_floor_delta: u64,
    /// Estimated term rotations.
    pub term_rotations_estimate: u64,
    /// Mean achieved rate in messages per second.
    pub achieved_rate_mean: f64,
    /// Resource summary.
    pub resources: ResourceSummary,
    /// Path of the published `*.jsonl` file when `--record` was set and
    /// summary file sync, publication and directory sync succeeded.
    pub record_path: Option<PathBuf>,
    /// Path of the uncommitted `*.jsonl.partial` staging file when `--record`
    /// was set and summary sync/commit failed. Never treat as valid evidence.
    pub incomplete_record_path: Option<PathBuf>,
    /// Secondary diagnostic from summary publication failure (including
    /// rollback details) or post-publication partial cleanup failure/skip.
    pub record_diagnostic: Option<String>,
}

/// Parses a duration string with `ms`, `s`, `m` or `h` suffix.
///
/// # Errors
///
/// Returns an error if the string is empty, zero or malformed.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    let (num_str, mult_ms): (&str, u64) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_000)
    } else {
        return Err(format!("duration {trimmed} must end with ms, s, m or h"));
    };
    let value: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid duration number in {trimmed}"))?;
    let total_ms = value
        .checked_mul(mult_ms)
        .ok_or_else(|| format!("duration {trimmed} overflowed"))?;
    if total_ms == 0 {
        return Err("duration must be positive".to_string());
    }
    Ok(Duration::from_millis(total_ms))
}

/// Runs a bounded functional soak according to `config`.
///
/// # Errors
///
/// Returns a configuration or setup error before a run verdict can be recorded.
pub fn run(config: &SoakConfig) -> Result<SoakOutcome, String> {
    if config.duration.is_zero() {
        return Err("duration must be positive".to_string());
    }
    if config.sample_interval.is_zero() {
        return Err("sample interval must be positive".to_string());
    }
    if Instant::now().checked_add(config.hard_deadline()).is_none() {
        return Err("hard deadline overflowed clock".to_string());
    }
    let _ = TermLength::try_new(config.term_length)
        .map_err(|cause| format!("invalid term length {}: {cause}", config.term_length))?;

    #[cfg(feature = "test-hooks")]
    if let Ok(raw) = std::env::var("KARYOS_BENCH_SOAK_TEST_HANG_MS")
        && let Ok(ms) = raw.parse::<u64>()
        && ms > 0
    {
        thread::sleep(Duration::from_millis(ms));
    }

    match config.mode {
        SoakMode::Embedded => run_embedded(config),
        SoakMode::IpcProcess => {
            #[cfg(target_os = "linux")]
            {
                run_ipc_process(config)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("ipc-process soak mode is supported on Linux only".to_string())
            }
        }
    }
}

/// Shared live publisher counters updated atomically on the data path.
#[derive(Debug)]
struct PubLive {
    accepted: AtomicU64,
    bytes: AtomicU64,
    digest: AtomicU64,
    back_pressured: AtomicU64,
    admin_action: AtomicU64,
    not_connected: AtomicU64,
}

impl Default for PubLive {
    fn default() -> Self {
        Self {
            accepted: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            digest: AtomicU64::new(INITIAL_DIGEST),
            back_pressured: AtomicU64::new(0),
            admin_action: AtomicU64::new(0),
            not_connected: AtomicU64::new(0),
        }
    }
}

/// Shared live subscriber counters for embedded mode.
#[derive(Debug)]
struct SubLive {
    received: AtomicU64,
    bytes: AtomicU64,
    fragmented: AtomicU64,
    digest: AtomicU64,
    /// Set while `SoakConfig::pad_end_after` holds the drained subscriber.
    #[cfg(feature = "test-hooks")]
    held: AtomicBool,
}

impl Default for SubLive {
    fn default() -> Self {
        Self {
            received: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            fragmented: AtomicU64::new(0),
            digest: AtomicU64::new(INITIAL_DIGEST),
            #[cfg(feature = "test-hooks")]
            held: AtomicBool::new(false),
        }
    }
}

#[derive(Debug, Clone)]
struct PubFinal {
    accepted: u64,
    bytes: u64,
    digest: u64,
    back_pressured: u64,
    admin_action: u64,
    not_connected: u64,
    client_stats: ClientStats,
}

#[derive(Debug, Clone)]
struct SubFinal {
    received: u64,
    bytes: u64,
    fragmented: u64,
    digest: u64,
    client_stats: ClientStats,
}

fn stream_config(term_length: u32) -> Result<StreamConfig, String> {
    let tl = TermLength::try_new(term_length)
        .map_err(|cause| format!("invalid term length {term_length}: {cause}"))?;
    Ok(StreamConfig {
        buffer: LogBufferConfig {
            term_length: tl,
            spare_slots: 6,
            max_subscribers: 2,
            mtu: DEFAULT_MTU,
            max_reserved: term_length / 8,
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
    })
}

fn latch_verdict(verdict: &mut Verdict, candidate: Verdict) {
    if verdict.is_pass() {
        *verdict = candidate;
    }
}

#[cfg(feature = "test-hooks")]
enum TeardownDiagInjector {
    Error(karyos_sys::diag::ErrorLog),
    Loss(karyos_sys::diag::LossReport),
}

#[cfg(feature = "test-hooks")]
impl TeardownDiagInjector {
    fn fire_and_drop(self) {
        match self {
            Self::Error(mut log) => {
                let _ = log.report(1, 42, 7, [3, 4], "injected teardown error during shutdown");
            }
            Self::Loss(mut report) => {
                let _ = report.record(&karyos_sys::diag::LossRecord {
                    time: 2,
                    kind: 5,
                    reason: 11,
                    lane: 2,
                    ..karyos_sys::diag::LossRecord::default()
                });
            }
        }
    }
}

#[cfg(feature = "test-hooks")]
type TeardownDiagOverride = (Option<ErrorLogReader>, Option<LossReportReader>);

#[cfg(feature = "test-hooks")]
fn prepare_teardown_diagnostic_fault(
    fault: Option<DiagnosticFault>,
) -> Result<(Option<TeardownDiagOverride>, Option<TeardownDiagInjector>), String> {
    match fault {
        Some(DiagnosticFault::ErrorDuringTeardown) => {
            let log = karyos_sys::diag::error_log(4, 100)
                .map_err(|cause| format!("test teardown error log: {cause}"))?;
            let reader = log.reader();
            Ok((
                Some((Some(reader), None)),
                Some(TeardownDiagInjector::Error(log)),
            ))
        }
        Some(DiagnosticFault::LossDuringTeardown) => {
            let report = karyos_sys::diag::loss_report(4)
                .map_err(|cause| format!("test teardown loss report: {cause}"))?;
            let reader = report.reader();
            Ok((
                Some((None, Some(reader))),
                Some(TeardownDiagInjector::Loss(report)),
            ))
        }
        _ => Ok((None, None)),
    }
}

#[cfg(feature = "test-hooks")]
fn apply_diagnostic_fault(
    fault: Option<DiagnosticFault>,
    error_log: ErrorLogReader,
    loss_report: LossReportReader,
    teardown_override: Option<TeardownDiagOverride>,
) -> Result<(ErrorLogReader, LossReportReader), String> {
    if let Some((err_override, loss_override)) = teardown_override {
        return Ok((
            err_override.unwrap_or(error_log),
            loss_override.unwrap_or(loss_report),
        ));
    }
    match fault {
        None
        | Some(DiagnosticFault::ErrorDuringTeardown)
        | Some(DiagnosticFault::LossDuringTeardown) => Ok((error_log, loss_report)),
        Some(DiagnosticFault::ErrorBeforeBaseline) => {
            let mut log = karyos_sys::diag::error_log(4, 100)
                .map_err(|cause| format!("test error log: {cause}"))?;
            let _ = log.report(1, 42, 7, [1, 2], "injected startup error before baseline");
            Ok((log.reader(), loss_report))
        }
        Some(DiagnosticFault::LossBeforeBaseline) => {
            let mut report = karyos_sys::diag::loss_report(4)
                .map_err(|cause| format!("test loss report: {cause}"))?;
            let _ = report.record(&karyos_sys::diag::LossRecord {
                time: 1,
                kind: 3,
                reason: 9,
                lane: 1,
                ..karyos_sys::diag::LossRecord::default()
            });
            Ok((error_log, report.reader()))
        }
        Some(DiagnosticFault::OverwrittenErrorHistory) => {
            let mut log = karyos_sys::diag::error_log(2, 0)
                .map_err(|cause| format!("test error log: {cause}"))?;
            for key in 0..4u64 {
                let _ = log.report(
                    key.saturating_add(1),
                    42,
                    7,
                    [key, 0],
                    "injected overwritten startup error",
                );
            }
            Ok((log.reader(), loss_report))
        }
    }
}

/// Bounded clock-check tick slice during drain and final shutdown waits.
const PHASE_CLOCK_TICK: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockPhase {
    PublishEnd,
    Drain,
    Shutdown,
}

fn check_phase_clock(
    phase_clock: &mut PhaseClock,
    monitor: &MonitorState,
    config: &SoakConfig,
    phase: ClockPhase,
) -> Result<(), Verdict> {
    #[cfg(feature = "test-hooks")]
    if let Some(fault) = config.clock_fault {
        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        let gap = monitor
            .sample_interval()
            .saturating_mul(3)
            .max(Duration::from_secs(2))
            .saturating_add(Duration::from_secs(1));
        let wall_jump = monitor
            .sample_interval()
            .saturating_mul(3)
            .max(Duration::from_secs(5))
            .saturating_add(Duration::from_secs(1));
        match (fault, phase) {
            (ClockFault::GapCrossingPublishEnd, ClockPhase::PublishEnd)
            | (ClockFault::GapDuringDrain, ClockPhase::Drain)
            | (ClockFault::GapDuringShutdown, ClockPhase::Shutdown) => {
                let fake_mono = now_mono.checked_add(gap).unwrap_or(now_mono);
                let fake_wall = now_wall.checked_add(gap).unwrap_or(now_wall);
                return phase_clock.check_at(monitor, fake_mono, fake_wall);
            }
            (ClockFault::WallJumpDuringDrain, ClockPhase::Drain)
            | (ClockFault::WallJumpDuringShutdown, ClockPhase::Shutdown) => {
                let fake_wall = now_wall.checked_add(wall_jump).unwrap_or(now_wall);
                return phase_clock.check_at(monitor, now_mono, fake_wall);
            }
            _ => {}
        }
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = (config, phase);
    phase_clock.check_now(monitor)
}

fn recv_worker_with_clocks<T, F>(
    rx: &std::sync::mpsc::Receiver<Result<T, Verdict>>,
    deadline: Instant,
    timeout_detail: String,
    disconnected_detail: String,
    mut on_tick: F,
) -> Result<T, Verdict>
where
    F: FnMut() -> Result<(), Verdict>,
{
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice = remaining.min(PHASE_CLOCK_TICK);
        match rx.recv_timeout(slice) {
            Ok(Ok(val)) => {
                on_tick()?;
                return Ok(val);
            }
            Ok(Err(v)) => {
                if matches!(v, Verdict::Timeout { .. }) {
                    on_tick()?;
                }
                return Err(v);
            }
            Err(RecvTimeoutError::Timeout) => {
                on_tick()?;
                if Instant::now() >= deadline {
                    return Err(Verdict::Timeout {
                        detail: timeout_detail,
                    });
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Verdict::Fail {
                    rule: "worker_disconnected",
                    detail: disconnected_detail,
                });
            }
        }
    }
}

fn commit_summary_record(
    writer: &mut RecordWriter,
    summary_line: &str,
    config: &SoakConfig,
) -> Result<PathBuf, String> {
    #[cfg(feature = "test-hooks")]
    if config.fail_record_sync {
        return writer.commit_summary_with(summary_line, |_| {
            Err(std::io::Error::other("injected record sync failure"))
        });
    }
    #[cfg(feature = "test-hooks")]
    if config.fail_record_dir_open {
        return writer.commit_summary_with_dir_sync(
            summary_line,
            std::fs::File::sync_data,
            |_| {
                Err(std::io::Error::other(
                    "injected record directory open failure",
                ))
            },
            std::fs::File::sync_all,
        );
    }
    #[cfg(feature = "test-hooks")]
    if config.fail_record_dir_sync {
        return writer.commit_summary_with_dir_sync(
            summary_line,
            std::fs::File::sync_data,
            |dir| std::fs::File::open(dir),
            |_| {
                Err(std::io::Error::other(
                    "injected record directory sync failure",
                ))
            },
        );
    }
    let _ = config;
    writer.commit_summary(summary_line)
}

fn append_secondary_record_error(verdict: &mut Verdict, cause: &str) {
    match verdict {
        Verdict::Pass => {}
        Verdict::Fail { detail, .. }
        | Verdict::Stall { detail }
        | Verdict::Timeout { detail }
        | Verdict::Invalid { detail } => {
            detail.push_str("; secondary record commit failure: ");
            detail.push_str(cause);
        }
    }
}

fn apply_summary_commit_result(
    writer: &mut RecordWriter,
    summary_line: &str,
    config: &SoakConfig,
    verdict: &mut Verdict,
    committed_record_path: &mut Option<PathBuf>,
    incomplete_record_path: &mut Option<PathBuf>,
    record_diagnostic: &mut Option<String>,
) {
    match commit_summary_record(writer, summary_line, config) {
        Ok(path) => {
            *committed_record_path = Some(path);
            if let Some(diag) = writer.cleanup_diagnostic() {
                *record_diagnostic = Some(diag.to_string());
            }
        }
        Err(cause) => {
            if verdict.is_pass() {
                *verdict = Verdict::Fail {
                    rule: "record_write",
                    detail: cause.clone(),
                };
            } else {
                append_secondary_record_error(verdict, &cause);
            }
            *incomplete_record_path = Some(writer.partial_path().to_path_buf());
            *record_diagnostic = Some(cause);
        }
    }
}

fn wait_for_baseline(
    counters: &CountersReader,
    deadline: Instant,
    abort: &AtomicBool,
) -> Result<CounterSnapshot, Verdict> {
    wait_for_baseline_with(|| CounterSnapshot::capture(counters), deadline, abort)
}

/// Waits until `capture` yields a snapshot with every position present at a
/// coherent `positions epoch` at or past [`next_coherent_positions_epoch`] of
/// the first snapshot.
///
/// The gauges of the first snapshot can predate the moment the clients took
/// their capabilities. The end of the run is compared with this baseline, so
/// it waits for a full pass, as the end does.
///
/// # Errors
///
/// Returns [`Verdict::Fail`] if `abort` is set, or [`Verdict::Timeout`] if no
/// such snapshot is observed before `deadline`.
pub fn wait_for_baseline_with<F>(
    mut capture: F,
    deadline: Instant,
    abort: &AtomicBool,
) -> Result<CounterSnapshot, Verdict>
where
    F: FnMut() -> CounterSnapshot,
{
    let start_epoch = capture().value("positions epoch").unwrap_or(0);
    let target_epoch = next_coherent_positions_epoch(start_epoch);
    while Instant::now() < deadline {
        if abort.load(Ordering::Acquire) {
            return Err(Verdict::Fail {
                rule: "worker_aborted",
                detail: "worker aborted before baseline snapshot".to_string(),
            });
        }
        let snap = capture();
        let epoch = snap.value("positions epoch").unwrap_or(0);
        let duty = snap.value("conductor duty at").unwrap_or(0);
        if epoch >= target_epoch
            && epoch & 1 == 0
            && duty > 0
            && snap.value("stream floor").is_some()
            && snap.subscriber_position().is_some()
        {
            return Ok(snap);
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(Verdict::Timeout {
        detail: "driver position sampling pass did not complete before startup deadline"
            .to_string(),
    })
}

/// Computes the first even `positions epoch` guaranteed to reflect one complete
/// driver sampling pass after `start_epoch`.
///
/// Odd epochs indicate an in-progress sampling pass; adding `2 + (start & 1)`
/// advances past any active pass plus one full fresh pass.
#[must_use]
pub const fn next_coherent_positions_epoch(start_epoch: u64) -> u64 {
    start_epoch
        .saturating_add(2)
        .saturating_add(start_epoch & 1)
}

/// Waits until `capture` yields a snapshot at a coherent (even) `positions
/// epoch` at or past [`next_coherent_positions_epoch`] of the starting snapshot.
///
/// # Errors
///
/// Returns [`Verdict::Invalid`] if no coherent snapshot is observed before
/// `deadline`, preventing end-of-run checks from reading a stale or mid-pass
/// snapshot.
pub fn wait_for_positions_flush_with<F>(
    mut capture: F,
    deadline: Instant,
) -> Result<CounterSnapshot, Verdict>
where
    F: FnMut() -> CounterSnapshot,
{
    let initial = capture();
    let start_epoch = initial.value("positions epoch").unwrap_or(0);
    let target_epoch = next_coherent_positions_epoch(start_epoch);
    while Instant::now() < deadline {
        let snap = capture();
        let cur_epoch = snap.value("positions epoch").unwrap_or(0);
        if cur_epoch >= target_epoch && cur_epoch & 1 == 0 {
            return Ok(snap);
        }
        thread::sleep(Duration::from_millis(5));
    }
    let last_epoch = capture().value("positions epoch").unwrap_or(0);
    Err(Verdict::Invalid {
        detail: format!(
            "driver position flush timed out at epoch {last_epoch} waiting for coherent even epoch {target_epoch}"
        ),
    })
}

fn wait_for_positions_flush(
    counters: &CountersReader,
    deadline: Instant,
) -> Result<CounterSnapshot, Verdict> {
    wait_for_positions_flush_with(|| CounterSnapshot::capture(counters), deadline)
}

fn pace_open_loop(start: Instant, sent: u64, rate: u64, stop: &AtomicBool) {
    if rate == 0 {
        return;
    }
    let due_ns = u128::from(sent)
        .saturating_mul(1_000_000_000)
        .checked_div(u128::from(rate))
        .unwrap_or(0);
    while !stop.load(Ordering::Acquire) {
        let elapsed_ns = start.elapsed().as_nanos();
        if elapsed_ns >= due_ns {
            break;
        }
        let remain_ns = due_ns.saturating_sub(elapsed_ns);
        if remain_ns > 500_000 {
            let sleep_ns = u64::try_from(remain_ns.saturating_sub(250_000).min(5_000_000))
                .unwrap_or(5_000_000);
            thread::sleep(Duration::from_nanos(sleep_ns));
        } else {
            thread::yield_now();
        }
    }
}

/// Whether a publisher is done: when told to stop or, with
/// `SoakConfig::pad_end_after`, once it has accepted that many messages or
/// must release its handles.
fn publish_ended(
    stop: &AtomicBool,
    release: &AtomicBool,
    accepted: u64,
    pad_end_after: Option<u64>,
) -> bool {
    match pad_end_after {
        Some(limit) => accepted >= limit || release.load(Ordering::Acquire),
        None => stop.load(Ordering::Acquire),
    }
}

/// Runs `offer` until it pads the term, once the run is stopping and the
/// subscriber is `held` (`SoakConfig::pad_end_after`). `offer` returns whether
/// the term was padded, or an error when the message had another outcome.
#[cfg(feature = "test-hooks")]
fn pad_term_while_held<F>(
    stop: &AtomicBool,
    held: &AtomicBool,
    release: &AtomicBool,
    mut offer: F,
) -> Result<(), Verdict>
where
    F: FnMut() -> Result<bool, String>,
{
    while !release.load(Ordering::Acquire) {
        if stop.load(Ordering::Acquire) && held.load(Ordering::Acquire) {
            match offer() {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(detail) => {
                    return Err(Verdict::Fail {
                        rule: "offer_error",
                        detail,
                    });
                }
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn join_bounded<T: Send + 'static>(
    handle: thread::JoinHandle<T>,
    timeout: Duration,
    label: &str,
) -> Result<T, Verdict> {
    join_bounded_with_clocks(handle, timeout, label, || Ok(()))
}

fn join_bounded_with_clocks<T: Send + 'static, F>(
    handle: thread::JoinHandle<T>,
    timeout: Duration,
    label: &str,
    mut on_tick: F,
) -> Result<T, Verdict>
where
    F: FnMut() -> Result<(), Verdict>,
{
    let (tx, rx) = channel();
    thread::spawn(move || {
        let _ = tx.send(handle.join());
    });
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice = remaining.min(PHASE_CLOCK_TICK);
        match rx.recv_timeout(slice) {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(_)) => {
                return Err(Verdict::Fail {
                    rule: "thread_panicked",
                    detail: format!("{label} thread panicked"),
                });
            }
            Err(RecvTimeoutError::Timeout) => {
                on_tick()?;
                if Instant::now() >= deadline {
                    return Err(Verdict::Timeout {
                        detail: format!(
                            "{label} thread did not stop within {} ms",
                            timeout.as_millis()
                        ),
                    });
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Verdict::Fail {
                    rule: "thread_join_error",
                    detail: format!("{label} join channel disconnected"),
                });
            }
        }
    }
}

fn run_embedded(config: &SoakConfig) -> Result<SoakOutcome, String> {
    let run_start = Instant::now();
    let hard_cap = run_start
        .checked_add(config.hard_deadline())
        .ok_or_else(|| "hard deadline overflowed clock".to_string())?;
    let startup_deadline = run_start
        .checked_add(config.startup_timeout)
        .ok_or_else(|| "startup deadline overflowed clock".to_string())?;
    let labels = Labels::detect();
    let unavailable = unavailable_platform_metrics();
    let sconfig = stream_config(config.term_length)?;

    let duty_stop = Arc::new(AtomicBool::new(false));
    let duty_stop_bg = Arc::clone(&duty_stop);
    let duty_idle = config.idle;
    let (setup_tx, setup_rx) = channel();
    let (duty_err_tx, duty_err_rx) = channel::<String>();
    #[cfg(feature = "test-hooks")]
    let (teardown_diag_override, teardown_injector) =
        prepare_teardown_diagnostic_fault(config.diagnostic_fault)?;

    let duty_handle = thread::spawn(move || -> Result<(), String> {
        let mut driver = match EmbeddedDriver::with_config(DriverConfig::default()) {
            Ok(d) => d,
            Err(cause) => {
                let msg = format!("embedded driver: {cause}");
                let _ = duty_err_tx.send(msg.clone());
                return Err(msg);
            }
        };
        if let Err(cause) = driver.add_stream(sconfig) {
            let msg = format!("add stream: {cause}");
            let _ = duty_err_tx.send(msg.clone());
            return Err(msg);
        }
        let pub_conductor = match driver.connect() {
            Ok(c) => c,
            Err(cause) => {
                let msg = format!("connect publisher: {cause}");
                let _ = duty_err_tx.send(msg.clone());
                return Err(msg);
            }
        };
        let sub_conductor = match driver.connect() {
            Ok(c) => c,
            Err(cause) => {
                let msg = format!("connect subscriber: {cause}");
                let _ = duty_err_tx.send(msg.clone());
                return Err(msg);
            }
        };
        let counters = driver.counters();
        let error_log = driver.error_log();
        let loss_report = driver.loss_report();
        if setup_tx
            .send((
                pub_conductor,
                sub_conductor,
                counters,
                error_log,
                loss_report,
            ))
            .is_err()
        {
            return Ok(());
        }
        let mut idle_count = 0u32;
        while !duty_stop_bg.load(Ordering::Acquire) {
            let work = match driver.do_work() {
                Ok(w) => w,
                Err(cause) => {
                    let msg = format!("driver duty: {cause}");
                    let _ = duty_err_tx.send(msg.clone());
                    return Err(msg);
                }
            };
            if work > 0 {
                idle_count = 0;
            } else {
                apply_idle(duty_idle, &mut idle_count);
            }
        }
        #[cfg(feature = "test-hooks")]
        if let Some(injector) = teardown_injector {
            injector.fire_and_drop();
        }
        Ok(())
    });

    let (pub_conductor, sub_conductor, counters, error_log, loss_report) =
        match setup_rx.recv_timeout(startup_deadline.saturating_duration_since(Instant::now())) {
            Ok(setup) => setup,
            Err(_) => {
                duty_stop.store(true, Ordering::Release);
                let _ = join_bounded(duty_handle, config.shutdown_timeout, "duty");
                let detail = duty_err_rx
                    .try_recv()
                    .unwrap_or_else(|_| "embedded driver setup did not complete".to_string());
                return Err(detail);
            }
        };

    let mut writer = match &config.record_dir {
        Some(dir) => match RecordWriter::create(dir, &labels.commit) {
            Ok(w) => Some(w),
            Err(cause) => {
                duty_stop.store(true, Ordering::Release);
                let _ = join_bounded(duty_handle, config.shutdown_timeout, "duty");
                return Err(cause);
            }
        },
        None => None,
    };

    if let Some(w) = writer.as_mut() {
        let header = HeaderRecord {
            labels: &labels,
            build_info: crate::wire::stage::BUILD,
            mode: config.mode.name(),
            seed: config.seed,
            duration_secs: config.duration.as_secs_f64(),
            term_length: config.term_length,
            target_rate: config.target_rate,
            idle_strategy: config.idle.name(),
            warmup_secs: config.effective_warmup().as_secs_f64(),
            startup_timeout_secs: config.startup_timeout.as_secs_f64(),
            stall_secs: config.stall_timeout.as_secs_f64(),
            drain_timeout_secs: config.drain_timeout.as_secs_f64(),
            shutdown_timeout_secs: config.shutdown_timeout.as_secs_f64(),
            sample_interval_secs: config.sample_interval.as_secs_f64(),
            rss_slack_bytes: config.rss_slack_bytes,
            unavailable_metrics: &unavailable,
        };
        if let Err(cause) = w.write_line(&header.to_json_line()) {
            duty_stop.store(true, Ordering::Release);
            let _ = join_bounded(duty_handle, config.shutdown_timeout, "duty");
            return Err(cause);
        }
    }

    let pub_stop = Arc::new(AtomicBool::new(false));
    let sub_abort = Arc::new(AtomicBool::new(false));
    let sub_drain_target = Arc::new(AtomicU64::new(u64::MAX));
    let sub_release = Arc::new(AtomicBool::new(false));
    let pub_release = Arc::new(AtomicBool::new(false));
    let pub_live = Arc::new(PubLive::default());
    let sub_live = Arc::new(SubLive::default());

    let (pub_done_tx, pub_done_rx) = channel::<Result<PubFinal, Verdict>>();
    let (sub_done_tx, sub_done_rx) = channel::<Result<SubFinal, Verdict>>();

    // Publisher thread.
    let pub_handle = {
        let stop = Arc::clone(&pub_stop);
        let release = Arc::clone(&pub_release);
        let live = Arc::clone(&pub_live);
        let pad_end_after = config.pad_end_after();
        #[cfg(feature = "test-hooks")]
        let subscriber = Arc::clone(&sub_live);
        let seed = config.seed;
        let target_rate = config.target_rate;
        let idle = config.idle;
        let hold_timeout = config.drain_timeout.saturating_add(config.shutdown_timeout);
        thread::spawn(move || {
            let ctx = match Context::builder()
                .idle_strategy(idle.into_client_idle())
                .build()
            {
                Ok(c) => c,
                Err(cause) => {
                    let _ = pub_done_tx.send(Err(Verdict::Fail {
                        rule: "client_setup",
                        detail: format!("publisher context failed {cause}"),
                    }));
                    return;
                }
            };
            let mut client = Client::with_conductor(pub_conductor, ctx);
            let mut publication =
                match client.add_exclusive_publication("karyos:ipc", StreamId::new(1)) {
                    Ok(p) => p,
                    Err(cause) => {
                        let _ = pub_done_tx.send(Err(Verdict::Fail {
                            rule: "publication_setup",
                            detail: format!("add exclusive publication failed {cause}"),
                        }));
                        return;
                    }
                };

            let mut buf = Vec::with_capacity(MAX_FRAGMENTED_BYTES);
            let mut sequence = 0u64;
            let mut bytes = 0u64;
            let mut digest = INITIAL_DIGEST;
            let mut back_pressured = 0u64;
            let mut admin_action = 0u64;
            let mut not_connected = 0u64;
            let mut last_pos: Option<u64> = None;
            let mut idle_count = 0u32;
            let mut last_beat = Instant::now();
            let pace_start = Instant::now();

            while !publish_ended(&stop, &release, sequence, pad_end_after) {
                if let Some(rate) = target_rate {
                    pace_open_loop(pace_start, sequence, rate, &stop);
                    if publish_ended(&stop, &release, sequence, pad_end_after) {
                        break;
                    }
                }
                let (len_u32, checksum) = fill_payload(seed, sequence, &mut buf);
                loop {
                    if last_beat.elapsed() >= Duration::from_millis(20) {
                        let _ = client.poll();
                        last_beat = Instant::now();
                    }
                    if publish_ended(&stop, &release, sequence, pad_end_after) {
                        break;
                    }
                    match publication.offer(&buf) {
                        Ok(accepted) => {
                            let pos = accepted.position();
                            if let Some(prev) = last_pos
                                && pos <= prev
                            {
                                let _ = pub_done_tx.send(Err(Verdict::Fail {
                                    rule: "position_not_strictly_increasing",
                                    detail: format!(
                                        "accepted position {pos} did not exceed previous {prev}"
                                    ),
                                }));
                                return;
                            }
                            last_pos = Some(pos);
                            let accepted_seq = sequence;
                            sequence = sequence.saturating_add(1);
                            bytes = bytes.saturating_add(u64::from(len_u32));
                            digest = advance_digest(digest, accepted_seq, len_u32, checksum);
                            live.accepted.store(sequence, Ordering::Release);
                            live.bytes.store(bytes, Ordering::Release);
                            live.digest.store(digest, Ordering::Release);
                            idle_count = 0;
                            break;
                        }
                        Err(OfferError::BackPressured) => {
                            back_pressured = back_pressured.saturating_add(1);
                            live.back_pressured.store(back_pressured, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Err(OfferError::AdminAction) => {
                            admin_action = admin_action.saturating_add(1);
                            live.admin_action.store(admin_action, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Err(OfferError::NotConnected) => {
                            not_connected = not_connected.saturating_add(1);
                            live.not_connected.store(not_connected, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Err(other) => {
                            let _ = pub_done_tx.send(Err(Verdict::Fail {
                                rule: "offer_error",
                                detail: format!("publication offer failed {other}"),
                            }));
                            return;
                        }
                    }
                }
            }

            #[cfg(feature = "test-hooks")]
            if pad_end_after.is_some() {
                let _ = fill_payload(seed, sequence, &mut buf);
                let padded = pad_term_while_held(&stop, &subscriber.held, &release, || {
                    match publication.offer(&buf) {
                        Err(OfferError::AdminAction) => Ok(true),
                        Err(OfferError::BackPressured) => Ok(false),
                        other => Err(format!("expected a padded term got {other:?}")),
                    }
                });
                if let Err(verdict) = padded {
                    let _ = pub_done_tx.send(Err(verdict));
                    return;
                }
                admin_action = admin_action.saturating_add(1);
            }

            let _ = client.poll();
            let stats = ClientStats {
                late_grants_released: client.late_grants_released(),
                publication_releases_failed: client.publication_releases_failed(),
                subscription_releases_failed: client.subscription_releases_failed(),
                pending_releases: client.pending_releases(),
                images_refused: 0,
                image_changes_lost: 0,
            };
            let _ = pub_done_tx.send(Ok(PubFinal {
                accepted: sequence,
                bytes,
                digest,
                back_pressured,
                admin_action,
                not_connected,
                client_stats: stats,
            }));

            // Hold handles through drain and end-of-run counter checks until released.
            let wait_start = Instant::now();
            while !release.load(Ordering::Acquire) && wait_start.elapsed() < hold_timeout {
                let _ = client.poll();
                thread::sleep(Duration::from_millis(5));
            }
            drop(publication);
            drop(client);
        })
    };

    // Subscriber thread.
    let sub_handle = {
        let abort = Arc::clone(&sub_abort);
        let drain_target = Arc::clone(&sub_drain_target);
        let release = Arc::clone(&sub_release);
        let live = Arc::clone(&sub_live);
        let seed = config.effective_subscriber_seed();
        let idle = config.idle;
        let drain_timeout = config.drain_timeout;
        let shutdown_timeout = config.shutdown_timeout;
        #[cfg(feature = "test-hooks")]
        let stall_after = config.stall_after();
        #[cfg(feature = "test-hooks")]
        let pad_end_after = config.pad_end_after();
        thread::spawn(move || {
            let ctx = match Context::builder()
                .idle_strategy(idle.into_client_idle())
                .build()
            {
                Ok(c) => c,
                Err(cause) => {
                    let _ = sub_done_tx.send(Err(Verdict::Fail {
                        rule: "client_setup",
                        detail: format!("subscriber context failed {cause}"),
                    }));
                    return;
                }
            };
            let mut client = Client::with_conductor(sub_conductor, ctx);
            let mut subscription = match client.add_subscription("karyos:ipc", StreamId::new(1)) {
                Ok(s) => s,
                Err(cause) => {
                    let _ = sub_done_tx.send(Err(Verdict::Fail {
                        rule: "subscription_setup",
                        detail: format!("add subscription failed {cause}"),
                    }));
                    return;
                }
            };

            let mut oracle = Oracle::new(seed);
            let mut idle_count = 0u32;
            let mut last_beat = Instant::now();
            let mut drain_started: Option<Instant> = None;

            loop {
                if abort.load(Ordering::Acquire) {
                    break;
                }
                if last_beat.elapsed() >= Duration::from_millis(20) {
                    let _ = client.poll();
                    last_beat = Instant::now();
                }

                #[cfg(feature = "test-hooks")]
                if stall_after.is_some_and(|limit| oracle.received() >= limit) {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }

                // Loaded before the poll: the target is set once the publisher has
                // stopped, so an empty poll after it has read all the publisher
                // wrote, padding included (karyos#1548).
                let target = drain_target.load(Ordering::Acquire);

                let mut verify_err = None;
                let summary = match subscription.poll(
                    |payload, _info| {
                        if verify_err.is_none()
                            && let Err(failure) = oracle.verify(payload)
                        {
                            verify_err = Some(failure);
                        }
                    },
                    MessageLimit::new(64),
                ) {
                    Ok(summary) => summary,
                    Err(cause) => {
                        let _ = sub_done_tx.send(Err(Verdict::Fail {
                            rule: "poll_error",
                            detail: format!("subscription poll failed {cause}"),
                        }));
                        return;
                    }
                };

                if let Some(failure) = verify_err {
                    let _ = sub_done_tx.send(Err(Verdict::Fail {
                        rule: failure.rule(),
                        detail: failure.to_string(),
                    }));
                    return;
                }

                if summary.stopped.is_some() || summary.stopped_at_seal {
                    let _ = sub_done_tx.send(Err(Verdict::Fail {
                        rule: "poll_anomaly",
                        detail: format!("unexpected poll summary {summary:?}"),
                    }));
                    return;
                }

                if summary.delivered > 0 {
                    live.received.store(oracle.received(), Ordering::Release);
                    live.bytes.store(oracle.bytes(), Ordering::Release);
                    live.fragmented
                        .store(oracle.fragmented(), Ordering::Release);
                    live.digest.store(oracle.digest(), Ordering::Release);
                    idle_count = 0;
                } else {
                    apply_idle(idle, &mut idle_count);
                }

                #[cfg(feature = "test-hooks")]
                if summary.delivered == 0
                    && pad_end_after.is_some_and(|limit| oracle.received() >= limit)
                {
                    live.held.store(true, Ordering::Release);
                    while drain_target.load(Ordering::Acquire) == u64::MAX
                        && !abort.load(Ordering::Acquire)
                    {
                        let _ = client.poll();
                        thread::sleep(Duration::from_millis(1));
                    }
                }

                if target != u64::MAX {
                    // Poll until idle at or past target so any trailing
                    // duplicate is read and rejected by the oracle.
                    if oracle.received() >= target && summary.delivered == 0 {
                        break;
                    }
                    let started = *drain_started.get_or_insert_with(Instant::now);
                    if started.elapsed() >= drain_timeout {
                        let _ = sub_done_tx.send(Err(Verdict::Timeout {
                            detail: format!(
                                "subscriber drain timed out at {} of {}",
                                oracle.received(),
                                target
                            ),
                        }));
                        return;
                    }
                }
            }

            if !abort.load(Ordering::Acquire) {
                let _ = client.poll();
                let stats = ClientStats {
                    late_grants_released: client.late_grants_released(),
                    publication_releases_failed: client.publication_releases_failed(),
                    subscription_releases_failed: client.subscription_releases_failed(),
                    pending_releases: client.pending_releases(),
                    images_refused: subscription.images_refused(),
                    image_changes_lost: subscription.image_changes_lost(),
                };
                let _ = sub_done_tx.send(Ok(SubFinal {
                    received: oracle.received(),
                    bytes: oracle.bytes(),
                    fragmented: oracle.fragmented(),
                    digest: oracle.digest(),
                    client_stats: stats,
                }));
            }

            let wait_start = Instant::now();
            while !release.load(Ordering::Acquire) && wait_start.elapsed() < shutdown_timeout {
                let _ = client.poll();
                thread::sleep(Duration::from_millis(5));
            }
            drop(subscription);
            drop(client);
        })
    };

    // Main monitor loop.
    let primary_pid = std::process::id();

    #[cfg(feature = "test-hooks")]
    let (error_log, loss_report) = match apply_diagnostic_fault(
        config.diagnostic_fault,
        error_log,
        loss_report,
        teardown_diag_override,
    ) {
        Ok(pair) => pair,
        Err(cause) => {
            pub_stop.store(true, Ordering::Release);
            pub_release.store(true, Ordering::Release);
            sub_release.store(true, Ordering::Release);
            sub_abort.store(true, Ordering::Release);
            let _ = join_bounded(pub_handle, config.shutdown_timeout, "publisher");
            let _ = join_bounded(sub_handle, config.shutdown_timeout, "subscriber");
            duty_stop.store(true, Ordering::Release);
            let _ = join_bounded(duty_handle, config.shutdown_timeout, "duty");
            return Err(cause);
        }
    };

    let mut verdict = Verdict::Pass;
    let mut diagnostics = DiagnosticMonitor::new(error_log, loss_report);

    // Wait for first delivery within startup deadline, checking diagnostics
    // from sequence 0 without draining startup history.
    while sub_live.received.load(Ordering::Acquire) == 0 {
        if let Ok(cause) = duty_err_rx.try_recv() {
            latch_verdict(
                &mut verdict,
                Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                },
            );
            break;
        }
        if let Ok(Err(v)) = pub_done_rx.try_recv() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if let Ok(Err(v)) = sub_done_rx.try_recv() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if let Err(v) = diagnostics.check() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if Instant::now() >= startup_deadline {
            latch_verdict(
                &mut verdict,
                Verdict::Timeout {
                    detail: format!(
                        "no delivery within startup timeout {} ms",
                        config.startup_timeout.as_millis()
                    ),
                },
            );
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }

    let monitor_cfg = MonitorConfig {
        term_length: config.term_length,
        sample_interval: config.sample_interval,
        warmup: config.effective_warmup(),
        rss_slack_bytes: config.rss_slack_bytes,
        required_metrics: RequiredResourceMetrics::for_current_platform(),
    };

    let mut monitor_opt = None;
    if verdict.is_pass() {
        match wait_for_baseline(&counters, startup_deadline, &sub_abort) {
            Ok(base) => {
                if let Err(v) = diagnostics.check() {
                    latch_verdict(&mut verdict, v);
                } else {
                    match MonitorState::new(monitor_cfg, base) {
                        Ok(m) => monitor_opt = Some(m),
                        Err(v) => latch_verdict(&mut verdict, v),
                    }
                }
            }
            Err(v) => {
                if let Err(diag_v) = diagnostics.check() {
                    latch_verdict(&mut verdict, diag_v);
                } else {
                    latch_verdict(&mut verdict, v);
                }
            }
        }
    }

    let active_start = Instant::now();
    let publish_end = active_start
        .checked_add(config.duration)
        .ok_or_else(|| "publish deadline overflowed clock".to_string())?;
    let mut last_sample_mono = active_start;
    let mut last_sample_wall = SystemTime::now();
    let mut last_accepted = pub_live.accepted.load(Ordering::Acquire);
    let mut last_received = sub_live.received.load(Ordering::Acquire);
    let mut last_accepted_at = active_start;
    let mut last_received_at = active_start;
    let mut prev_sample_received = last_received;
    let mut interval_rate_min: Option<f64> = None;
    let mut interval_rate_max: Option<f64> = None;

    while verdict.is_pass() && Instant::now() < publish_end {
        let now = Instant::now();
        if now >= hard_cap {
            if let Some(mon) = monitor_opt.as_ref()
                && let Err(v) = mon.check_clocks(
                    now.saturating_duration_since(last_sample_mono),
                    signed_wall_delta_ms(last_sample_wall, SystemTime::now()),
                )
            {
                latch_verdict(&mut verdict, v);
            } else {
                latch_verdict(
                    &mut verdict,
                    Verdict::Timeout {
                        detail: "hard runtime cap exceeded".to_string(),
                    },
                );
            }
            break;
        }

        let next_tick = last_sample_mono
            .checked_add(config.sample_interval)
            .map_or(publish_end, |t| t.min(publish_end));
        let sleep_for = next_tick
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        if !sleep_for.is_zero() {
            thread::sleep(sleep_for);
        }

        if let Ok(cause) = duty_err_rx.try_recv() {
            verdict = Verdict::Fail {
                rule: "duty_error",
                detail: cause,
            };
            break;
        }
        if let Ok(Err(v)) = pub_done_rx.try_recv() {
            verdict = v;
            break;
        }
        if let Ok(Err(v)) = sub_done_rx.try_recv() {
            verdict = v;
            break;
        }

        let cur_accepted = pub_live.accepted.load(Ordering::Acquire);
        let cur_received = sub_live.received.load(Ordering::Acquire);
        let check_now = Instant::now();
        let wall_now = SystemTime::now();
        let mono_delta = check_now.saturating_duration_since(last_sample_mono);
        let wall_delta_ms = signed_wall_delta_ms(last_sample_wall, wall_now);
        if cur_accepted > last_accepted {
            last_accepted = cur_accepted;
            last_accepted_at = check_now;
        }
        if cur_received > last_received {
            last_received = cur_received;
            last_received_at = check_now;
        }
        if let Some(mon) = monitor_opt.as_ref()
            && let Err(v) = mon.check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix: "",
                mono_delta,
                wall_delta_ms,
                pub_idle: check_now.saturating_duration_since(last_accepted_at),
                sub_idle: check_now.saturating_duration_since(last_received_at),
                stall_timeout: config.stall_timeout,
                accepted: cur_accepted,
                received: cur_received,
            })
        {
            latch_verdict(&mut verdict, v);
            break;
        }

        if mono_delta >= config.sample_interval {
            // Read all live progress counters adjacently at the common sample
            // instant before counter capture and process resource sampling.
            let sample_elapsed = check_now.saturating_duration_since(active_start);
            let sample_accepted = pub_live.accepted.load(Ordering::Acquire);
            let sample_bytes_accepted = pub_live.bytes.load(Ordering::Acquire);
            let sample_back_pressured = pub_live.back_pressured.load(Ordering::Acquire);
            let sample_admin_action = pub_live.admin_action.load(Ordering::Acquire);
            let sample_not_connected = pub_live.not_connected.load(Ordering::Acquire);
            let sample_received = sub_live.received.load(Ordering::Acquire);
            let sample_bytes_received = sub_live.bytes.load(Ordering::Acquire);
            let sample_fragmented_received = sub_live.fragmented.load(Ordering::Acquire);

            let snap = CounterSnapshot::capture(&counters);
            let res = [sample_process(primary_pid)];

            let dt_secs = mono_delta.as_secs_f64().max(f64::MIN_POSITIVE);
            let delta_recv = sample_received.saturating_sub(prev_sample_received);
            let rate = (delta_recv as f64) / dt_secs;
            interval_rate_min = Some(interval_rate_min.map_or(rate, |m| m.min(rate)));
            interval_rate_max = Some(interval_rate_max.map_or(rate, |m| m.max(rate)));
            prev_sample_received = sample_received;

            if let Some(w) = writer.as_mut() {
                let rec = SampleRecord {
                    elapsed_secs: sample_elapsed.as_secs_f64(),
                    accepted: sample_accepted,
                    received: sample_received,
                    bytes_accepted: sample_bytes_accepted,
                    bytes_received: sample_bytes_received,
                    fragmented_received: sample_fragmented_received,
                    interval_rate: rate,
                    back_pressured: sample_back_pressured,
                    admin_action: sample_admin_action,
                    not_connected: sample_not_connected,
                    stream_head: snap.value("stream head"),
                    stream_floor: snap.value("stream floor"),
                    subscriber_position: snap.subscriber_position().map(|(_, v)| v),
                    resources: &res,
                };
                if let Err(cause) = w.write_line(&rec.to_json_line()) {
                    verdict = Verdict::Fail {
                        rule: "record_write",
                        detail: cause,
                    };
                    break;
                }
            }

            if let Ok(cause) = duty_err_rx.try_recv() {
                verdict = Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                };
                break;
            }
            if let Some(mon) = monitor_opt.as_mut() {
                let input = SampleInput {
                    elapsed: sample_elapsed,
                    mono_delta,
                    wall_delta_ms,
                    counters: &snap,
                    resources: &res,
                };
                if let Err(v) = mon.observe(&input) {
                    verdict = v;
                    break;
                }
            }
            if let Err(v) = diagnostics.check() {
                latch_verdict(&mut verdict, v);
                break;
            }

            last_sample_mono = check_now;
            last_sample_wall = wall_now;
        }
    }

    let mut phase_clock = PhaseClock::new(last_sample_mono, last_sample_wall);
    if verdict.is_pass()
        && let Some(mon) = monitor_opt.as_ref()
        && let Err(v) = check_phase_clock(&mut phase_clock, mon, config, ClockPhase::PublishEnd)
    {
        latch_verdict(&mut verdict, v);
    }

    // Stop publisher first.
    pub_stop.store(true, Ordering::Release);
    if !verdict.is_pass() {
        sub_abort.store(true, Ordering::Release);
    }

    let mut pub_final: Option<PubFinal> = None;
    let mut sub_final: Option<SubFinal> = None;

    if verdict.is_pass() {
        let stop_deadline = Instant::now()
            .checked_add(config.shutdown_timeout)
            .map_or(hard_cap, |d| d.min(hard_cap));
        let mon_ref = monitor_opt.as_ref();
        match recv_worker_with_clocks(
            &pub_done_rx,
            stop_deadline,
            "publisher did not stop within shutdown timeout".to_string(),
            "publisher channel disconnected before final report".to_string(),
            || {
                if let Some(mon) = mon_ref {
                    phase_clock.check_now(mon)
                } else {
                    Ok(())
                }
            },
        ) {
            Ok(pf) => {
                sub_drain_target.store(pf.accepted, Ordering::Release);
                pub_final = Some(pf);
            }
            Err(v) => {
                latch_verdict(&mut verdict, v);
                sub_abort.store(true, Ordering::Release);
            }
        }
    }

    if verdict.is_pass() {
        let drain_deadline = Instant::now()
            .checked_add(config.drain_timeout)
            .map_or(hard_cap, |d| d.min(hard_cap));
        let mon_ref = monitor_opt.as_ref();
        match recv_worker_with_clocks(
            &sub_done_rx,
            drain_deadline,
            "subscriber did not drain within drain timeout".to_string(),
            "subscriber channel disconnected before final report".to_string(),
            || {
                if let Some(mon) = mon_ref {
                    check_phase_clock(&mut phase_clock, mon, config, ClockPhase::Drain)
                } else {
                    Ok(())
                }
            },
        ) {
            Ok(sf) => sub_final = Some(sf),
            Err(v) => {
                latch_verdict(&mut verdict, v);
                sub_abort.store(true, Ordering::Release);
            }
        }
    }

    let active_secs = active_start.elapsed().as_secs_f64().max(f64::MIN_POSITIVE);

    let mut stream_floor_delta = 0u64;
    if verdict.is_pass() {
        match (&pub_final, &sub_final) {
            (Some(pf), Some(sf)) => {
                if let Ok(cause) = duty_err_rx.try_recv() {
                    verdict = Verdict::Fail {
                        rule: "duty_error",
                        detail: cause,
                    };
                } else if let Err(v) = validate_final_totals(&FinalTotals {
                    accepted: pf.accepted,
                    received: sf.received,
                    bytes_accepted: pf.bytes,
                    bytes_received: sf.bytes,
                    publisher_digest: pf.digest,
                    subscriber_digest: sf.digest,
                }) {
                    verdict = v;
                } else if let Err(v) = pf.client_stats.check_zero("publisher") {
                    verdict = v;
                } else if let Err(v) = sf.client_stats.check_zero("subscriber") {
                    verdict = v;
                } else if let Err(v) = diagnostics.check() {
                    latch_verdict(&mut verdict, v);
                } else if let Some(mon) = monitor_opt.as_ref() {
                    let flush_deadline = Instant::now()
                        .checked_add(Duration::from_millis(250))
                        .map_or(hard_cap, |d| d.min(hard_cap));
                    match wait_for_positions_flush(&counters, flush_deadline).and_then(
                        |final_snap| {
                            phase_clock.check_now(mon)?;
                            mon.check_end(&final_snap, &[primary_pid])
                        },
                    ) {
                        Ok(delta) => {
                            stream_floor_delta = delta;
                            if let Err(v) = diagnostics.check() {
                                latch_verdict(&mut verdict, v);
                            }
                        }
                        Err(v) => latch_verdict(&mut verdict, v),
                    }
                } else {
                    verdict = Verdict::Invalid {
                        detail: "monitor state was absent at end of run".to_string(),
                    };
                }
            }
            _ => {
                verdict = Verdict::Invalid {
                    detail: "missing worker final report at end of run".to_string(),
                };
            }
        }
    }

    let totals_semantics = if pub_final.is_some() && sub_final.is_some() {
        TOTALS_COHERENT
    } else {
        TOTALS_APPROXIMATE
    };
    let mut summary_committed = false;
    let mut committed_record_path: Option<PathBuf> = None;
    let mut incomplete_record_path: Option<PathBuf> = None;
    let mut record_diagnostic: Option<String> = None;
    if !verdict.is_pass()
        && let Some(w) = writer.as_mut()
    {
        let accepted = pub_final
            .as_ref()
            .map_or_else(|| pub_live.accepted.load(Ordering::Acquire), |p| p.accepted);
        let bytes_accepted = pub_final
            .as_ref()
            .map_or_else(|| pub_live.bytes.load(Ordering::Acquire), |p| p.bytes);
        let received = sub_final
            .as_ref()
            .map_or_else(|| sub_live.received.load(Ordering::Acquire), |s| s.received);
        let bytes_received = sub_final
            .as_ref()
            .map_or_else(|| sub_live.bytes.load(Ordering::Acquire), |s| s.bytes);
        let fragmented_received = sub_final.as_ref().map_or_else(
            || sub_live.fragmented.load(Ordering::Acquire),
            |s| s.fragmented,
        );
        let publisher_digest = pub_final
            .as_ref()
            .map_or_else(|| pub_live.digest.load(Ordering::Acquire), |p| p.digest);
        let subscriber_digest = sub_final
            .as_ref()
            .map_or_else(|| sub_live.digest.load(Ordering::Acquire), |s| s.digest);
        let back_pressured = pub_final.as_ref().map_or_else(
            || pub_live.back_pressured.load(Ordering::Acquire),
            |p| p.back_pressured,
        );
        let admin_action = pub_final.as_ref().map_or_else(
            || pub_live.admin_action.load(Ordering::Acquire),
            |p| p.admin_action,
        );
        let not_connected = pub_final.as_ref().map_or_else(
            || pub_live.not_connected.load(Ordering::Acquire),
            |p| p.not_connected,
        );
        let term_rotations_estimate = bytes_accepted
            .checked_div(u64::from(config.term_length))
            .unwrap_or(0);
        let achieved_rate_mean = (received as f64) / active_secs;
        let res_summary = monitor_opt
            .as_ref()
            .map_or_else(ResourceSummary::default, |m| {
                m.resource_summary(primary_pid)
            });
        let summary_line = SummaryRecord {
            verdict: &verdict,
            totals: totals_semantics,
            achieved_duration_secs: active_secs,
            accepted,
            received,
            bytes_accepted,
            bytes_received,
            fragmented_received,
            publisher_digest,
            subscriber_digest,
            back_pressured,
            admin_action,
            not_connected,
            stream_floor_delta,
            term_rotations_estimate,
            offered_rate: config.target_rate,
            achieved_rate_mean,
            interval_rate_min,
            interval_rate_max,
            resources: res_summary,
            alloc_count_build: cfg!(feature = "alloc-count"),
            unavailable_metrics: &unavailable,
        }
        .to_json_line();
        apply_summary_commit_result(
            w,
            &summary_line,
            config,
            &mut verdict,
            &mut committed_record_path,
            &mut incomplete_record_path,
            &mut record_diagnostic,
        );
        summary_committed = true;
    }

    // Release handles and join worker threads under one shared shutdown deadline.
    pub_release.store(true, Ordering::Release);
    sub_release.store(true, Ordering::Release);
    sub_abort.store(true, Ordering::Release);

    let shutdown_deadline = Instant::now()
        .checked_add(config.shutdown_timeout)
        .map_or(hard_cap, |d| d.min(hard_cap));

    let check_shutdown_clocks = verdict.is_pass();
    let mon_ref = monitor_opt.as_ref();
    if let Err(v) = join_bounded_with_clocks(
        pub_handle,
        shutdown_deadline.saturating_duration_since(Instant::now()),
        "publisher",
        || {
            if check_shutdown_clocks && let Some(mon) = mon_ref {
                phase_clock.check_now(mon)
            } else {
                Ok(())
            }
        },
    ) {
        latch_verdict(&mut verdict, v);
    }
    let check_shutdown_clocks = verdict.is_pass();
    if let Err(v) = join_bounded_with_clocks(
        sub_handle,
        shutdown_deadline.saturating_duration_since(Instant::now()),
        "subscriber",
        || {
            if check_shutdown_clocks && let Some(mon) = mon_ref {
                phase_clock.check_now(mon)
            } else {
                Ok(())
            }
        },
    ) {
        latch_verdict(&mut verdict, v);
    }
    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }
    duty_stop.store(true, Ordering::Release);
    let check_shutdown_clocks = verdict.is_pass();
    match join_bounded_with_clocks(
        duty_handle,
        shutdown_deadline.saturating_duration_since(Instant::now()),
        "duty",
        || {
            if check_shutdown_clocks && let Some(mon) = mon_ref {
                phase_clock.check_now(mon)
            } else {
                Ok(())
            }
        },
    ) {
        Ok(Ok(())) => {}
        Ok(Err(cause)) => {
            latch_verdict(
                &mut verdict,
                Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                },
            );
        }
        Err(v) => latch_verdict(&mut verdict, v),
    }

    // Scan diagnostics after the final writer (driver duty thread) has stopped,
    // using the still-valid Arc-backed readers, before finalizing the verdict.
    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }
    if verdict.is_pass()
        && let Some(mon) = monitor_opt.as_ref()
        && let Err(v) = check_phase_clock(&mut phase_clock, mon, config, ClockPhase::Shutdown)
    {
        latch_verdict(&mut verdict, v);
    }

    let accepted = pub_final
        .as_ref()
        .map_or_else(|| pub_live.accepted.load(Ordering::Acquire), |p| p.accepted);
    let bytes_accepted = pub_final
        .as_ref()
        .map_or_else(|| pub_live.bytes.load(Ordering::Acquire), |p| p.bytes);
    let received = sub_final
        .as_ref()
        .map_or_else(|| sub_live.received.load(Ordering::Acquire), |s| s.received);
    let bytes_received = sub_final
        .as_ref()
        .map_or_else(|| sub_live.bytes.load(Ordering::Acquire), |s| s.bytes);
    let fragmented_received = sub_final.as_ref().map_or_else(
        || sub_live.fragmented.load(Ordering::Acquire),
        |s| s.fragmented,
    );
    let publisher_digest = pub_final
        .as_ref()
        .map_or_else(|| pub_live.digest.load(Ordering::Acquire), |p| p.digest);
    let subscriber_digest = sub_final
        .as_ref()
        .map_or_else(|| sub_live.digest.load(Ordering::Acquire), |s| s.digest);
    let back_pressured = pub_final.as_ref().map_or_else(
        || pub_live.back_pressured.load(Ordering::Acquire),
        |p| p.back_pressured,
    );
    let admin_action = pub_final.as_ref().map_or_else(
        || pub_live.admin_action.load(Ordering::Acquire),
        |p| p.admin_action,
    );
    let not_connected = pub_final.as_ref().map_or_else(
        || pub_live.not_connected.load(Ordering::Acquire),
        |p| p.not_connected,
    );
    let term_rotations_estimate = bytes_accepted
        .checked_div(u64::from(config.term_length))
        .unwrap_or(0);
    let achieved_rate_mean = (received as f64) / active_secs;
    let res_summary = monitor_opt
        .as_ref()
        .map_or_else(ResourceSummary::default, |m| {
            m.resource_summary(primary_pid)
        });

    if let Some(w) = writer.as_mut()
        && !summary_committed
    {
        let summary_line = SummaryRecord {
            verdict: &verdict,
            totals: totals_semantics,
            achieved_duration_secs: active_secs,
            accepted,
            received,
            bytes_accepted,
            bytes_received,
            fragmented_received,
            publisher_digest,
            subscriber_digest,
            back_pressured,
            admin_action,
            not_connected,
            stream_floor_delta,
            term_rotations_estimate,
            offered_rate: config.target_rate,
            achieved_rate_mean,
            interval_rate_min,
            interval_rate_max,
            resources: res_summary,
            alloc_count_build: cfg!(feature = "alloc-count"),
            unavailable_metrics: &unavailable,
        }
        .to_json_line();
        apply_summary_commit_result(
            w,
            &summary_line,
            config,
            &mut verdict,
            &mut committed_record_path,
            &mut incomplete_record_path,
            &mut record_diagnostic,
        );
    }

    Ok(SoakOutcome {
        verdict,
        achieved_duration_secs: active_secs,
        accepted,
        received,
        bytes_accepted,
        bytes_received,
        fragmented_received,
        publisher_digest,
        subscriber_digest,
        back_pressured,
        admin_action,
        not_connected,
        stream_floor_delta,
        term_rotations_estimate,
        achieved_rate_mean,
        resources: res_summary,
        record_path: committed_record_path,
        incomplete_record_path,
        record_diagnostic,
    })
}

#[cfg(target_os = "linux")]
fn run_ipc_process(config: &SoakConfig) -> Result<SoakOutcome, String> {
    use karyos_client::OfferOutcome;
    use karyos_driver::{IpcConfig, SystemClock};

    let run_start = Instant::now();
    let hard_cap = run_start
        .checked_add(config.hard_deadline())
        .ok_or_else(|| "hard deadline overflowed clock".to_string())?;
    let startup_deadline = run_start
        .checked_add(config.startup_timeout)
        .ok_or_else(|| "startup deadline overflowed clock".to_string())?;
    let labels = Labels::detect();
    let unavailable = unavailable_platform_metrics();

    let private_dir = ipc::PrivateDir::create()?;
    let sconfig = stream_config(config.term_length)?;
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

    let mut driver = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        ipc_cfg,
        Box::new(SystemClock::new()),
    )
    .map_err(|cause| format!("ipc driver: {cause}"))?;
    let stream_handle = driver
        .add_stream(sconfig)
        .map_err(|cause| format!("ipc add stream: {cause}"))?;
    let mut publication = driver
        .publication(stream_handle)
        .map_err(|cause| format!("ipc publication: {cause}"))?;
    let counters = driver.counters();
    let error_log = driver.error_log();
    let loss_report = driver.loss_report();

    let duty_stop = Arc::new(AtomicBool::new(false));
    let duty_stop_bg = Arc::clone(&duty_stop);
    let duty_idle = config.idle;
    let (duty_err_tx, duty_err_rx) = channel::<String>();
    #[cfg(feature = "test-hooks")]
    let (teardown_diag_override, teardown_injector) =
        prepare_teardown_diagnostic_fault(config.diagnostic_fault)?;
    let duty_handle = thread::spawn(move || -> Result<(), String> {
        let mut idle_count = 0u32;
        while !duty_stop_bg.load(Ordering::Acquire) {
            let work = match driver.do_work() {
                Ok(w) => w,
                Err(cause) => {
                    let msg = format!("ipc driver duty: {cause}");
                    let _ = duty_err_tx.send(msg.clone());
                    return Err(msg);
                }
            };
            if work > 0 {
                idle_count = 0;
            } else {
                apply_idle(duty_idle, &mut idle_count);
            }
        }
        #[cfg(feature = "test-hooks")]
        if let Some(injector) = teardown_injector {
            injector.fire_and_drop();
        }
        Ok(())
    });

    let mut child = match ipc::ChildGuard::spawn(
        private_dir.path(),
        config.effective_subscriber_seed(),
        config.drain_timeout,
        config.shutdown_timeout,
        config.idle,
        config.stall_after(),
        config.pad_end_after(),
    ) {
        Ok(c) => c,
        Err(cause) => {
            duty_stop.store(true, Ordering::Release);
            let _ = join_bounded(duty_handle, config.shutdown_timeout, "ipc_duty");
            return Err(cause);
        }
    };

    let mut writer = match &config.record_dir {
        Some(dir) => match RecordWriter::create(dir, &labels.commit) {
            Ok(w) => Some(w),
            Err(cause) => {
                child.kill_and_reap();
                duty_stop.store(true, Ordering::Release);
                let _ = join_bounded(duty_handle, config.shutdown_timeout, "ipc_duty");
                return Err(cause);
            }
        },
        None => None,
    };

    if let Some(w) = writer.as_mut() {
        let header = HeaderRecord {
            labels: &labels,
            build_info: crate::wire::stage::BUILD,
            mode: config.mode.name(),
            seed: config.seed,
            duration_secs: config.duration.as_secs_f64(),
            term_length: config.term_length,
            target_rate: config.target_rate,
            idle_strategy: config.idle.name(),
            warmup_secs: config.effective_warmup().as_secs_f64(),
            startup_timeout_secs: config.startup_timeout.as_secs_f64(),
            stall_secs: config.stall_timeout.as_secs_f64(),
            drain_timeout_secs: config.drain_timeout.as_secs_f64(),
            shutdown_timeout_secs: config.shutdown_timeout.as_secs_f64(),
            sample_interval_secs: config.sample_interval.as_secs_f64(),
            rss_slack_bytes: config.rss_slack_bytes,
            unavailable_metrics: &unavailable,
        };
        if let Err(cause) = w.write_line(&header.to_json_line()) {
            child.kill_and_reap();
            duty_stop.store(true, Ordering::Release);
            let _ = join_bounded(duty_handle, config.shutdown_timeout, "ipc_duty");
            return Err(cause);
        }
    }

    let pub_stop = Arc::new(AtomicBool::new(false));
    let pub_release = Arc::new(AtomicBool::new(false));
    let pub_live = Arc::new(PubLive::default());
    let (pub_done_tx, pub_done_rx) = channel::<Result<PubFinal, Verdict>>();

    let pub_handle = {
        let stop = Arc::clone(&pub_stop);
        let release = Arc::clone(&pub_release);
        let live = Arc::clone(&pub_live);
        let pad_end_after = config.pad_end_after();
        #[cfg(feature = "test-hooks")]
        let subscriber = Arc::clone(child.progress());
        let seed = config.seed;
        let target_rate = config.target_rate;
        let idle = config.idle;
        let hold_timeout = config.drain_timeout.saturating_add(config.shutdown_timeout);
        thread::spawn(move || {
            let mut buf = Vec::with_capacity(MAX_FRAGMENTED_BYTES);
            let mut sequence = 0u64;
            let mut bytes = 0u64;
            let mut digest = INITIAL_DIGEST;
            let mut back_pressured = 0u64;
            let mut admin_action = 0u64;
            let mut not_connected = 0u64;
            let mut last_pos: Option<u64> = None;
            let mut idle_count = 0u32;
            let pace_start = Instant::now();

            while !publish_ended(&stop, &release, sequence, pad_end_after) {
                if let Some(rate) = target_rate {
                    pace_open_loop(pace_start, sequence, rate, &stop);
                    if publish_ended(&stop, &release, sequence, pad_end_after) {
                        break;
                    }
                }
                let (len_u32, checksum) = fill_payload(seed, sequence, &mut buf);
                loop {
                    if publish_ended(&stop, &release, sequence, pad_end_after) {
                        break;
                    }
                    match publication.offer(&buf) {
                        Ok(OfferOutcome::Accepted { position, .. }) => {
                            if let Some(prev) = last_pos
                                && position <= prev
                            {
                                let _ = pub_done_tx.send(Err(Verdict::Fail {
                                    rule: "position_not_strictly_increasing",
                                    detail: format!(
                                        "accepted position {position} did not exceed previous {prev}"
                                    ),
                                }));
                                return;
                            }
                            last_pos = Some(position);
                            let accepted_seq = sequence;
                            sequence = sequence.saturating_add(1);
                            bytes = bytes.saturating_add(u64::from(len_u32));
                            digest = advance_digest(digest, accepted_seq, len_u32, checksum);
                            live.accepted.store(sequence, Ordering::Release);
                            live.bytes.store(bytes, Ordering::Release);
                            live.digest.store(digest, Ordering::Release);
                            idle_count = 0;
                            break;
                        }
                        Ok(OfferOutcome::BackPressured) => {
                            back_pressured = back_pressured.saturating_add(1);
                            live.back_pressured.store(back_pressured, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Ok(OfferOutcome::AdminAction) => {
                            admin_action = admin_action.saturating_add(1);
                            live.admin_action.store(admin_action, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Ok(OfferOutcome::NotConnected) => {
                            not_connected = not_connected.saturating_add(1);
                            live.not_connected.store(not_connected, Ordering::Release);
                            apply_idle(idle, &mut idle_count);
                        }
                        Ok(other) => {
                            let _ = pub_done_tx.send(Err(Verdict::Fail {
                                rule: "offer_error",
                                detail: format!("unexpected ipc offer outcome {other:?}"),
                            }));
                            return;
                        }
                        Err(cause) => {
                            let _ = pub_done_tx.send(Err(Verdict::Fail {
                                rule: "offer_error",
                                detail: format!("ipc publication offer failed {cause}"),
                            }));
                            return;
                        }
                    }
                }
            }

            #[cfg(feature = "test-hooks")]
            if pad_end_after.is_some() {
                let _ = fill_payload(seed, sequence, &mut buf);
                let padded = pad_term_while_held(&stop, &subscriber.held, &release, || {
                    match publication.offer(&buf) {
                        Ok(OfferOutcome::AdminAction) => Ok(true),
                        Ok(OfferOutcome::BackPressured) => Ok(false),
                        other => Err(format!("expected a padded term got {other:?}")),
                    }
                });
                if let Err(verdict) = padded {
                    let _ = pub_done_tx.send(Err(verdict));
                    return;
                }
                admin_action = admin_action.saturating_add(1);
            }

            let _ = pub_done_tx.send(Ok(PubFinal {
                accepted: sequence,
                bytes,
                digest,
                back_pressured,
                admin_action,
                not_connected,
                client_stats: ClientStats::default(),
            }));

            // Hold publication through drain and end-of-run counter checks until released.
            let wait_start = Instant::now();
            while !release.load(Ordering::Acquire) && wait_start.elapsed() < hold_timeout {
                thread::sleep(Duration::from_millis(5));
            }
            drop(publication);
        })
    };

    let primary_pid = std::process::id();
    let child_pid = child.pid();
    let dummy_abort = AtomicBool::new(false);

    #[cfg(feature = "test-hooks")]
    let (error_log, loss_report) = match apply_diagnostic_fault(
        config.diagnostic_fault,
        error_log,
        loss_report,
        teardown_diag_override,
    ) {
        Ok(pair) => pair,
        Err(cause) => {
            pub_stop.store(true, Ordering::Release);
            pub_release.store(true, Ordering::Release);
            child.kill_and_reap();
            let _ = join_bounded(pub_handle, config.shutdown_timeout, "ipc_publisher");
            duty_stop.store(true, Ordering::Release);
            let _ = join_bounded(duty_handle, config.shutdown_timeout, "ipc_duty");
            return Err(cause);
        }
    };

    let mut verdict = Verdict::Pass;
    let mut diagnostics = DiagnosticMonitor::new(error_log, loss_report);

    // Wait for first delivery within startup deadline, checking diagnostics
    // from sequence 0 without draining startup history.
    while child.progress().received.load(Ordering::Acquire) == 0 {
        if let Ok(cause) = duty_err_rx.try_recv() {
            latch_verdict(
                &mut verdict,
                Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                },
            );
            break;
        }
        if let Err(v) = child.check_alive() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if let Ok(Err(v)) = pub_done_rx.try_recv() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if let Err(v) = diagnostics.check() {
            latch_verdict(&mut verdict, v);
            break;
        }
        if Instant::now() >= startup_deadline {
            latch_verdict(
                &mut verdict,
                Verdict::Timeout {
                    detail: format!(
                        "no ipc delivery within startup timeout {} ms",
                        config.startup_timeout.as_millis()
                    ),
                },
            );
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }

    let monitor_cfg = MonitorConfig {
        term_length: config.term_length,
        sample_interval: config.sample_interval,
        warmup: config.effective_warmup(),
        rss_slack_bytes: config.rss_slack_bytes,
        required_metrics: RequiredResourceMetrics::for_current_platform(),
    };

    let mut monitor_opt = None;
    if verdict.is_pass() {
        match wait_for_baseline(&counters, startup_deadline, &dummy_abort) {
            Ok(base) => {
                if let Err(v) = diagnostics.check() {
                    latch_verdict(&mut verdict, v);
                } else {
                    match MonitorState::new(monitor_cfg, base) {
                        Ok(m) => monitor_opt = Some(m),
                        Err(v) => latch_verdict(&mut verdict, v),
                    }
                }
            }
            Err(v) => {
                if let Err(diag_v) = diagnostics.check() {
                    latch_verdict(&mut verdict, diag_v);
                } else {
                    latch_verdict(&mut verdict, v);
                }
            }
        }
    }

    let active_start = Instant::now();
    let publish_end = active_start
        .checked_add(config.duration)
        .ok_or_else(|| "publish deadline overflowed clock".to_string())?;
    let mut last_sample_mono = active_start;
    let mut last_sample_wall = SystemTime::now();
    let mut last_accepted = pub_live.accepted.load(Ordering::Acquire);
    let mut last_received = child.progress().received.load(Ordering::Acquire);
    let mut last_accepted_at = active_start;
    let mut last_received_at = active_start;
    let mut prev_sample_received = last_received;
    let mut interval_rate_min: Option<f64> = None;
    let mut interval_rate_max: Option<f64> = None;

    while verdict.is_pass() && Instant::now() < publish_end {
        let now = Instant::now();
        if now >= hard_cap {
            if let Some(mon) = monitor_opt.as_ref()
                && let Err(v) = mon.check_clocks(
                    now.saturating_duration_since(last_sample_mono),
                    signed_wall_delta_ms(last_sample_wall, SystemTime::now()),
                )
            {
                latch_verdict(&mut verdict, v);
            } else {
                latch_verdict(
                    &mut verdict,
                    Verdict::Timeout {
                        detail: "hard runtime cap exceeded".to_string(),
                    },
                );
            }
            break;
        }

        let next_tick = last_sample_mono
            .checked_add(config.sample_interval)
            .map_or(publish_end, |t| t.min(publish_end));
        let sleep_for = next_tick
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        if !sleep_for.is_zero() {
            thread::sleep(sleep_for);
        }

        if let Ok(cause) = duty_err_rx.try_recv() {
            verdict = Verdict::Fail {
                rule: "duty_error",
                detail: cause,
            };
            break;
        }
        if let Err(v) = child.check_alive() {
            verdict = v;
            break;
        }
        if let Ok(Err(v)) = pub_done_rx.try_recv() {
            verdict = v;
            break;
        }

        let cur_accepted = pub_live.accepted.load(Ordering::Acquire);
        let cur_received = child.progress().received.load(Ordering::Acquire);
        let check_now = Instant::now();
        let wall_now = SystemTime::now();
        let mono_delta = check_now.saturating_duration_since(last_sample_mono);
        let wall_delta_ms = signed_wall_delta_ms(last_sample_wall, wall_now);
        if cur_accepted > last_accepted {
            last_accepted = cur_accepted;
            last_accepted_at = check_now;
        }
        if cur_received > last_received {
            last_received = cur_received;
            last_received_at = check_now;
        }
        if let Some(mon) = monitor_opt.as_ref()
            && let Err(v) = mon.check_tick_clocks_and_stalls(&StallCheckInput {
                mode_prefix: "ipc ",
                mono_delta,
                wall_delta_ms,
                pub_idle: check_now.saturating_duration_since(last_accepted_at),
                sub_idle: check_now.saturating_duration_since(last_received_at),
                stall_timeout: config.stall_timeout,
                accepted: cur_accepted,
                received: cur_received,
            })
        {
            latch_verdict(&mut verdict, v);
            break;
        }

        if mono_delta >= config.sample_interval {
            // Read all live progress counters adjacently at the common sample
            // instant before counter capture and process resource sampling.
            let sample_elapsed = check_now.saturating_duration_since(active_start);
            let sample_accepted = pub_live.accepted.load(Ordering::Acquire);
            let sample_bytes_accepted = pub_live.bytes.load(Ordering::Acquire);
            let sample_back_pressured = pub_live.back_pressured.load(Ordering::Acquire);
            let sample_admin_action = pub_live.admin_action.load(Ordering::Acquire);
            let sample_not_connected = pub_live.not_connected.load(Ordering::Acquire);
            let child_progress = child.progress();
            let sample_received = child_progress.received.load(Ordering::Acquire);
            let sample_bytes_received = child_progress.bytes.load(Ordering::Acquire);
            let sample_fragmented_received = child_progress.fragmented.load(Ordering::Acquire);

            let snap = CounterSnapshot::capture(&counters);
            let res = [sample_process(primary_pid), sample_process(child_pid)];

            let dt_secs = mono_delta.as_secs_f64().max(f64::MIN_POSITIVE);
            let delta_recv = sample_received.saturating_sub(prev_sample_received);
            let rate = (delta_recv as f64) / dt_secs;
            interval_rate_min = Some(interval_rate_min.map_or(rate, |m| m.min(rate)));
            interval_rate_max = Some(interval_rate_max.map_or(rate, |m| m.max(rate)));
            prev_sample_received = sample_received;

            if let Some(w) = writer.as_mut() {
                let rec = SampleRecord {
                    elapsed_secs: sample_elapsed.as_secs_f64(),
                    accepted: sample_accepted,
                    received: sample_received,
                    bytes_accepted: sample_bytes_accepted,
                    bytes_received: sample_bytes_received,
                    fragmented_received: sample_fragmented_received,
                    interval_rate: rate,
                    back_pressured: sample_back_pressured,
                    admin_action: sample_admin_action,
                    not_connected: sample_not_connected,
                    stream_head: snap.value("stream head"),
                    stream_floor: snap.value("stream floor"),
                    subscriber_position: snap.subscriber_position().map(|(_, v)| v),
                    resources: &res,
                };
                if let Err(cause) = w.write_line(&rec.to_json_line()) {
                    verdict = Verdict::Fail {
                        rule: "record_write",
                        detail: cause,
                    };
                    break;
                }
            }

            if let Ok(cause) = duty_err_rx.try_recv() {
                verdict = Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                };
                break;
            }
            if let Some(mon) = monitor_opt.as_mut() {
                let input = SampleInput {
                    elapsed: sample_elapsed,
                    mono_delta,
                    wall_delta_ms,
                    counters: &snap,
                    resources: &res,
                };
                if let Err(v) = mon.observe(&input) {
                    verdict = v;
                    break;
                }
            }
            if let Err(v) = diagnostics.check() {
                latch_verdict(&mut verdict, v);
                break;
            }

            last_sample_mono = check_now;
            last_sample_wall = wall_now;
        }
    }

    let mut phase_clock = PhaseClock::new(last_sample_mono, last_sample_wall);
    if verdict.is_pass()
        && let Some(mon) = monitor_opt.as_ref()
        && let Err(v) = check_phase_clock(&mut phase_clock, mon, config, ClockPhase::PublishEnd)
    {
        latch_verdict(&mut verdict, v);
    }

    pub_stop.store(true, Ordering::Release);
    let mut pub_final: Option<PubFinal> = None;
    let mut child_final: Option<ipc::ChildDone> = None;

    if verdict.is_pass() {
        let stop_deadline = Instant::now()
            .checked_add(config.shutdown_timeout)
            .map_or(hard_cap, |d| d.min(hard_cap));
        let mon_ref = monitor_opt.as_ref();
        match recv_worker_with_clocks(
            &pub_done_rx,
            stop_deadline,
            "ipc publisher did not stop within shutdown timeout".to_string(),
            "ipc publisher channel disconnected before final report".to_string(),
            || {
                if let Some(mon) = mon_ref {
                    phase_clock.check_now(mon)
                } else {
                    Ok(())
                }
            },
        ) {
            Ok(pf) => {
                child.request_drain(pf.accepted);
                pub_final = Some(pf);
            }
            Err(v) => latch_verdict(&mut verdict, v),
        }
    }

    if verdict.is_pass() {
        let wait = config
            .drain_timeout
            .min(hard_cap.saturating_duration_since(Instant::now()));
        let mon_ref = monitor_opt.as_ref();
        match child.wait_done_checked(wait, || {
            if let Some(mon) = mon_ref {
                check_phase_clock(&mut phase_clock, mon, config, ClockPhase::Drain)
            } else {
                Ok(())
            }
        }) {
            Ok(done) => child_final = Some(done),
            Err(v) => latch_verdict(&mut verdict, v),
        }
    }

    let active_secs = active_start.elapsed().as_secs_f64().max(f64::MIN_POSITIVE);

    let mut stream_floor_delta = 0u64;
    if verdict.is_pass() {
        match (&pub_final, &child_final) {
            (Some(pf), Some(cf)) => {
                if let Ok(cause) = duty_err_rx.try_recv() {
                    verdict = Verdict::Fail {
                        rule: "duty_error",
                        detail: cause,
                    };
                } else if let Err(v) = validate_final_totals(&FinalTotals {
                    accepted: pf.accepted,
                    received: cf.received,
                    bytes_accepted: pf.bytes,
                    bytes_received: cf.bytes,
                    publisher_digest: pf.digest,
                    subscriber_digest: cf.digest,
                }) {
                    verdict = v;
                } else if let Err(v) = cf.client_stats.check_zero("ipc_subscriber") {
                    verdict = v;
                } else if let Err(v) = diagnostics.check() {
                    latch_verdict(&mut verdict, v);
                } else if let Some(mon) = monitor_opt.as_ref() {
                    let flush_deadline = Instant::now()
                        .checked_add(Duration::from_millis(250))
                        .map_or(hard_cap, |d| d.min(hard_cap));
                    match wait_for_positions_flush(&counters, flush_deadline).and_then(
                        |final_snap| {
                            phase_clock.check_now(mon)?;
                            mon.check_end(&final_snap, &[primary_pid, child_pid])
                        },
                    ) {
                        Ok(delta) => {
                            stream_floor_delta = delta;
                            if let Err(v) = diagnostics.check() {
                                latch_verdict(&mut verdict, v);
                            }
                        }
                        Err(v) => latch_verdict(&mut verdict, v),
                    }
                } else {
                    verdict = Verdict::Invalid {
                        detail: "monitor state was absent at end of ipc run".to_string(),
                    };
                }
            }
            _ => {
                verdict = Verdict::Invalid {
                    detail: "missing worker final report at end of ipc run".to_string(),
                };
            }
        }
    }

    let totals_semantics = if pub_final.is_some() && child_final.is_some() {
        TOTALS_COHERENT
    } else {
        TOTALS_APPROXIMATE
    };
    let mut summary_committed = false;
    let mut committed_record_path: Option<PathBuf> = None;
    let mut incomplete_record_path: Option<PathBuf> = None;
    let mut record_diagnostic: Option<String> = None;
    if !verdict.is_pass()
        && let Some(w) = writer.as_mut()
    {
        let accepted = pub_final
            .as_ref()
            .map_or_else(|| pub_live.accepted.load(Ordering::Acquire), |p| p.accepted);
        let bytes_accepted = pub_final
            .as_ref()
            .map_or_else(|| pub_live.bytes.load(Ordering::Acquire), |p| p.bytes);
        let received = child_final.as_ref().map_or_else(
            || child.progress().received.load(Ordering::Acquire),
            |c| c.received,
        );
        let bytes_received = child_final.as_ref().map_or_else(
            || child.progress().bytes.load(Ordering::Acquire),
            |c| c.bytes,
        );
        let fragmented_received = child_final.as_ref().map_or_else(
            || child.progress().fragmented.load(Ordering::Acquire),
            |c| c.fragmented,
        );
        let publisher_digest = pub_final
            .as_ref()
            .map_or_else(|| pub_live.digest.load(Ordering::Acquire), |p| p.digest);
        let subscriber_digest = child_final.as_ref().map_or_else(
            || child.progress().digest.load(Ordering::Acquire),
            |c| c.digest,
        );
        let back_pressured = pub_final.as_ref().map_or_else(
            || pub_live.back_pressured.load(Ordering::Acquire),
            |p| p.back_pressured,
        );
        let admin_action = pub_final.as_ref().map_or_else(
            || pub_live.admin_action.load(Ordering::Acquire),
            |p| p.admin_action,
        );
        let not_connected = pub_final.as_ref().map_or_else(
            || pub_live.not_connected.load(Ordering::Acquire),
            |p| p.not_connected,
        );
        let term_rotations_estimate = bytes_accepted
            .checked_div(u64::from(config.term_length))
            .unwrap_or(0);
        let achieved_rate_mean = (received as f64) / active_secs;
        let res_summary = monitor_opt
            .as_ref()
            .map_or_else(ResourceSummary::default, |m| {
                m.resource_summary(primary_pid)
            });
        let summary_line = SummaryRecord {
            verdict: &verdict,
            totals: totals_semantics,
            achieved_duration_secs: active_secs,
            accepted,
            received,
            bytes_accepted,
            bytes_received,
            fragmented_received,
            publisher_digest,
            subscriber_digest,
            back_pressured,
            admin_action,
            not_connected,
            stream_floor_delta,
            term_rotations_estimate,
            offered_rate: config.target_rate,
            achieved_rate_mean,
            interval_rate_min,
            interval_rate_max,
            resources: res_summary,
            alloc_count_build: cfg!(feature = "alloc-count"),
            unavailable_metrics: &unavailable,
        }
        .to_json_line();
        apply_summary_commit_result(
            w,
            &summary_line,
            config,
            &mut verdict,
            &mut committed_record_path,
            &mut incomplete_record_path,
            &mut record_diagnostic,
        );
        summary_committed = true;
    }

    let shutdown_deadline = Instant::now()
        .checked_add(config.shutdown_timeout)
        .map_or(hard_cap, |d| d.min(hard_cap));

    let mon_ref = monitor_opt.as_ref();
    if verdict.is_pass() {
        if let Err(v) = child.release_and_wait_checked(
            shutdown_deadline.saturating_duration_since(Instant::now()),
            || {
                if let Some(mon) = mon_ref {
                    phase_clock.check_now(mon)
                } else {
                    Ok(())
                }
            },
        ) {
            latch_verdict(&mut verdict, v);
        }
    } else {
        child.kill_and_reap();
    }

    pub_release.store(true, Ordering::Release);
    let check_shutdown_clocks = verdict.is_pass();
    if let Err(v) = join_bounded_with_clocks(
        pub_handle,
        shutdown_deadline.saturating_duration_since(Instant::now()),
        "ipc_publisher",
        || {
            if check_shutdown_clocks && let Some(mon) = mon_ref {
                phase_clock.check_now(mon)
            } else {
                Ok(())
            }
        },
    ) {
        latch_verdict(&mut verdict, v);
    }
    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }
    duty_stop.store(true, Ordering::Release);
    let check_shutdown_clocks = verdict.is_pass();
    match join_bounded_with_clocks(
        duty_handle,
        shutdown_deadline.saturating_duration_since(Instant::now()),
        "ipc_duty",
        || {
            if check_shutdown_clocks && let Some(mon) = mon_ref {
                phase_clock.check_now(mon)
            } else {
                Ok(())
            }
        },
    ) {
        Ok(Ok(())) => {}
        Ok(Err(cause)) => {
            latch_verdict(
                &mut verdict,
                Verdict::Fail {
                    rule: "duty_error",
                    detail: cause,
                },
            );
        }
        Err(v) => latch_verdict(&mut verdict, v),
    }

    // Scan diagnostics after the final writer (IPC driver duty thread) has
    // stopped, using the still-valid Arc-backed readers, before finalizing the
    // verdict.
    if verdict.is_pass()
        && let Err(v) = diagnostics.check()
    {
        latch_verdict(&mut verdict, v);
    }
    if verdict.is_pass()
        && let Some(mon) = monitor_opt.as_ref()
        && let Err(v) = check_phase_clock(&mut phase_clock, mon, config, ClockPhase::Shutdown)
    {
        latch_verdict(&mut verdict, v);
    }
    drop(private_dir);

    let accepted = pub_final
        .as_ref()
        .map_or_else(|| pub_live.accepted.load(Ordering::Acquire), |p| p.accepted);
    let bytes_accepted = pub_final
        .as_ref()
        .map_or_else(|| pub_live.bytes.load(Ordering::Acquire), |p| p.bytes);
    let received = child_final.as_ref().map_or_else(
        || child.progress().received.load(Ordering::Acquire),
        |c| c.received,
    );
    let bytes_received = child_final.as_ref().map_or_else(
        || child.progress().bytes.load(Ordering::Acquire),
        |c| c.bytes,
    );
    let fragmented_received = child_final.as_ref().map_or_else(
        || child.progress().fragmented.load(Ordering::Acquire),
        |c| c.fragmented,
    );
    let publisher_digest = pub_final
        .as_ref()
        .map_or_else(|| pub_live.digest.load(Ordering::Acquire), |p| p.digest);
    let subscriber_digest = child_final.as_ref().map_or_else(
        || child.progress().digest.load(Ordering::Acquire),
        |c| c.digest,
    );
    let back_pressured = pub_final.as_ref().map_or_else(
        || pub_live.back_pressured.load(Ordering::Acquire),
        |p| p.back_pressured,
    );
    let admin_action = pub_final.as_ref().map_or_else(
        || pub_live.admin_action.load(Ordering::Acquire),
        |p| p.admin_action,
    );
    let not_connected = pub_final.as_ref().map_or_else(
        || pub_live.not_connected.load(Ordering::Acquire),
        |p| p.not_connected,
    );
    let term_rotations_estimate = bytes_accepted
        .checked_div(u64::from(config.term_length))
        .unwrap_or(0);
    let achieved_rate_mean = (received as f64) / active_secs;
    let res_summary = monitor_opt
        .as_ref()
        .map_or_else(ResourceSummary::default, |m| {
            m.resource_summary(primary_pid)
        });

    if let Some(w) = writer.as_mut()
        && !summary_committed
    {
        let summary_line = SummaryRecord {
            verdict: &verdict,
            totals: totals_semantics,
            achieved_duration_secs: active_secs,
            accepted,
            received,
            bytes_accepted,
            bytes_received,
            fragmented_received,
            publisher_digest,
            subscriber_digest,
            back_pressured,
            admin_action,
            not_connected,
            stream_floor_delta,
            term_rotations_estimate,
            offered_rate: config.target_rate,
            achieved_rate_mean,
            interval_rate_min,
            interval_rate_max,
            resources: res_summary,
            alloc_count_build: cfg!(feature = "alloc-count"),
            unavailable_metrics: &unavailable,
        }
        .to_json_line();
        apply_summary_commit_result(
            w,
            &summary_line,
            config,
            &mut verdict,
            &mut committed_record_path,
            &mut incomplete_record_path,
            &mut record_diagnostic,
        );
    }

    Ok(SoakOutcome {
        verdict,
        achieved_duration_secs: active_secs,
        accepted,
        received,
        bytes_accepted,
        bytes_received,
        fragmented_received,
        publisher_digest,
        subscriber_digest,
        back_pressured,
        admin_action,
        not_connected,
        stream_floor_delta,
        term_rotations_estimate,
        achieved_rate_mean,
        resources: res_summary,
        record_path: committed_record_path,
        incomplete_record_path,
        record_diagnostic,
    })
}

#[cfg(all(test, feature = "test-hooks"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]
mod tests {
    use super::*;

    const HEADER: &str = "{\"type\":\"header\"}";
    const SUMMARY: &str = "{\"type\":\"summary\"}";

    struct RecordDir(PathBuf);

    impl RecordDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("karyos-soak-commit-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn files(&self) -> Vec<PathBuf> {
            std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect()
        }
    }

    impl Drop for RecordDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What one commit of a summary leaves.
    struct Applied {
        verdict: Verdict,
        committed: Option<PathBuf>,
        incomplete: Option<PathBuf>,
        diagnostic: Option<String>,
    }

    /// Commits a summary to a real staged record in `dir`, as a run with
    /// `verdict` does.
    fn apply(dir: &RecordDir, config: &SoakConfig, verdict: Verdict) -> Applied {
        let mut writer = RecordWriter::create(&dir.0, "test").unwrap();
        writer.write_line(HEADER).unwrap();
        let mut applied = Applied {
            verdict,
            committed: None,
            incomplete: None,
            diagnostic: None,
        };
        apply_summary_commit_result(
            &mut writer,
            SUMMARY,
            config,
            &mut applied.verdict,
            &mut applied.committed,
            &mut applied.incomplete,
            &mut applied.diagnostic,
        );
        applied
    }

    fn config() -> SoakConfig {
        SoakConfig::new(SoakMode::Embedded, Duration::from_secs(1))
    }

    /// Each fault of the commit, with the cause it injects.
    fn faults() -> [(&'static str, SoakConfig, &'static str); 3] {
        let (mut sync, mut dir_open, mut dir_sync) = (config(), config(), config());
        sync.fail_record_sync = true;
        dir_open.fail_record_dir_open = true;
        dir_sync.fail_record_dir_sync = true;
        [
            ("sync", sync, "injected record sync failure"),
            (
                "dir-open",
                dir_open,
                "injected record directory open failure",
            ),
            (
                "dir-sync",
                dir_sync,
                "injected record directory sync failure",
            ),
        ]
    }

    /// Only the staged file is left, and it is named as incomplete.
    fn assert_only_the_partial_file_stays(dir: &RecordDir, applied: &Applied, cause: &str) {
        assert_eq!(applied.committed, None, "{cause}");
        let partial = applied.incomplete.clone().expect("the partial file");
        assert!(
            partial.to_string_lossy().ends_with(".jsonl.partial"),
            "{}",
            partial.display()
        );
        assert_eq!(dir.files(), vec![partial], "{cause}");
        let diagnostic = applied.diagnostic.as_deref().expect("a diagnostic");
        assert!(diagnostic.contains(cause), "{diagnostic}");
    }

    #[test]
    fn a_pass_whose_record_fails_ends_as_record_write() {
        for (name, config, cause) in faults() {
            let dir = RecordDir::new(&format!("pass-{name}"));
            let applied = apply(&dir, &config, Verdict::Pass);
            assert_eq!(
                applied.verdict.code(),
                "fail:record_write",
                "{}",
                applied.verdict
            );
            assert!(
                applied.verdict.detail().contains(cause),
                "{}",
                applied.verdict
            );
            assert_only_the_partial_file_stays(&dir, &applied, cause);
        }
    }

    #[test]
    fn an_earlier_verdict_stays_when_the_record_fails_too() {
        for (name, config, cause) in faults() {
            for earlier in [
                Verdict::Fail {
                    rule: "error_log",
                    detail: "earlier cause".to_string(),
                },
                Verdict::Invalid {
                    detail: "earlier cause".to_string(),
                },
            ] {
                let dir = RecordDir::new(&format!("earlier-{name}"));
                let code = earlier.code().to_string();
                let applied = apply(&dir, &config, earlier);
                assert_eq!(applied.verdict.code(), code, "{}", applied.verdict);
                let detail = applied.verdict.detail();
                assert!(
                    detail.starts_with("earlier cause; secondary record commit failure: "),
                    "{detail}"
                );
                assert!(detail.contains(cause), "{detail}");
                assert_only_the_partial_file_stays(&dir, &applied, cause);
            }
        }
    }

    #[test]
    fn a_pass_whose_record_is_committed_stays_a_pass() {
        let dir = RecordDir::new("committed");
        let applied = apply(&dir, &config(), Verdict::Pass);
        assert_eq!(applied.verdict, Verdict::Pass);
        assert_eq!((applied.incomplete, applied.diagnostic), (None, None));
        let committed = applied.committed.expect("a committed record");
        assert_eq!(dir.files(), vec![committed.clone()]);
        let content = std::fs::read_to_string(&committed).unwrap();
        assert_eq!(content, format!("{HEADER}\n{SUMMARY}\n"));
    }
}
