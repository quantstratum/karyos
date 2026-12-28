// SPDX-License-Identifier: Apache-2.0

//! Counter, clock and resource invariant checks for functional soak runs
//! (karyos#1470).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::{Duration, Instant, SystemTime};

use karyos_driver::counters::{TYPE_EVENTS, TYPE_GAUGE, TYPE_POSITION, TYPE_TIMESTAMP};
use karyos_sys::counters::{
    CellRead, CounterKeys, CounterMetadata, CountersReader, KIND_NONE, KIND_SUBSCRIBER,
};
use karyos_sys::diag::{ErrorLogReader, LossReportReader};
use karyos_sys::diag_ring::ScanStop;

use super::resources::{ProcessResources, RequiredResourceMetrics, median_u64};

/// Maximum number of post-warmup samples in the first and last RSS comparison
/// windows. Shorter histories compare their first half with their last half so
/// the two windows never share a sample.
pub const RSS_WINDOW_SAMPLES: usize = 5;

/// Minimum number of post-warmup readings of each required resource metric.
/// One reading has nothing to be compared with, so it cannot show growth.
pub const MIN_POST_WARMUP_READINGS: u64 = 2;

/// Minimum number of periodic samples required for a valid soak verdict.
pub const MIN_REQUIRED_SAMPLES: u64 = 2;

/// Maximum `loans outstanding` allowed while traffic is active: one standing
/// exclusive publication write loan plus one active subscriber read loan.
pub const MAX_IN_FLIGHT_LOANS: u64 = 2;

/// Maximum `loans outstanding` allowed at quiescent end while the exclusive
/// publication is still held.
pub const MAX_QUIESCENT_LOANS: u64 = 1;

/// Counter label tracking active term loans across streams.
pub const LOANS_OUTSTANDING: &str = "loans outstanding";

/// Counter label of the slots that wait for a loan to end before cleaning.
pub const SLOTS_QUARANTINED: &str = "slots quarantined";

/// Maximum `slots quarantined` at any time: the slot of the exclusive
/// publication's standing loan. A message that ends exactly at the term end
/// leaves the loan on that term until the next append, and the conductor may
/// want to clean the slot before then. The subscriber adds none: it ends its
/// loan before it publishes its position.
pub const MAX_QUARANTINED_SLOTS: u64 = 1;

/// Counter labels that must read zero at every sample.
///
/// Verified against `karyos-driver/src/counters.rs::LABELS`.
pub const ZERO_COUNTERS: [&str; 18] = [
    "terminal",
    "counter overflows",
    "counters unavailable",
    "clients faulty",
    "clients timed out",
    "claims aborted at deadline",
    "claim clock steps back",
    "participants revoked",
    "required participants lost",
    "required bounds withdrawn",
    "retirement pool exhausted",
    "error events dropped",
    "error records overwritten",
    "loss records overwritten",
    "overruns rejoin at head",
    "overruns snapshot",
    "overruns close",
    "replay fallbacks",
];

/// Counter labels that must remain equal to their post-setup baseline.
///
/// `positions epoch` is intentionally excluded because it increments on every
/// position sampling pass and is checked as monotone instead.
pub const BASELINE_COUNTERS: [&str; 10] = [
    "clients admitted",
    "clients connected",
    "clients retired",
    "streams active",
    "streams retiring",
    "streams freed",
    "streams removed",
    "stream leases live",
    "driver pid",
    "driver started at",
];

/// Counter labels that may vary while work is in flight and must return to
/// their exact post-setup baseline after drain before handles are dropped.
pub const END_BASELINE_COUNTERS: [&str; 2] =
    ["hand-over entries held", "spare reservations in use"];

/// Timestamp counter labels that must advance between samples.
pub const ADVANCING_TIMESTAMPS: [&str; 2] = ["conductor duty at", "positions sampled at"];

/// Position counter labels that must never decrease.
pub const MONOTONE_POSITIONS: [&str; 3] = ["stream head", "stream limit", "stream floor"];

/// Prefix of subscriber position counter labels allocated by the driver.
pub const SUBSCRIBER_POSITION_PREFIX: &str = "subscriber position ";

/// Final verdict of a soak run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every soak invariant passed.
    Pass,
    /// A soak invariant failed with a machine readable rule name.
    Fail {
        /// Short machine readable rule identifier.
        rule: &'static str,
        /// Human readable explanation.
        detail: String,
    },
    /// Progress stalled past the configured deadline.
    Stall {
        /// Human readable explanation.
        detail: String,
    },
    /// The run exceeded its hard deadline.
    Timeout {
        /// Human readable explanation.
        detail: String,
    },
    /// Measurement invalidated by host suspend or clock jump.
    Invalid {
        /// Human readable explanation.
        detail: String,
    },
}

impl Verdict {
    /// Machine readable verdict tag written to the JSONL summary.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::Pass => "pass".to_string(),
            Self::Fail { rule, .. } => format!("fail:{rule}"),
            Self::Stall { .. } => "stall".to_string(),
            Self::Timeout { .. } => "timeout".to_string(),
            Self::Invalid { .. } => "invalid".to_string(),
        }
    }

    /// Human readable detail text for the verdict.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Pass => "all soak invariants held",
            Self::Fail { detail, .. }
            | Self::Stall { detail }
            | Self::Timeout { detail }
            | Self::Invalid { detail } => detail.as_str(),
        }
    }

    /// Whether the run passed.
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.detail())
    }
}

/// One allocated counter cell read from [`CountersReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterCell {
    /// Counter type id (`TYPE_EVENTS`, `TYPE_GAUGE`, `TYPE_POSITION`, `TYPE_TIMESTAMP`).
    pub type_id: u64,
    /// Current counter value.
    pub value: u64,
}

/// Whether `metadata` is that of the driver's own counter `label`, which this
/// monitor may look at. A copied trace point, an application and a network backend
/// can use the same label with a type or keys of their own.
///
/// The gauges and timestamps are those that the monitor reads. Every other
/// driver-wide label is one of an event count.
fn is_the_drivers(metadata: &CounterMetadata, label: &str) -> bool {
    let keys = metadata.keys;
    if label.starts_with(SUBSCRIBER_POSITION_PREFIX) {
        return metadata.type_id == TYPE_POSITION && keys.kind == KIND_SUBSCRIBER;
    }
    if MONOTONE_POSITIONS.contains(&label) {
        return metadata.type_id == TYPE_POSITION && keys.kind == KIND_NONE && keys.stream != 0;
    }
    let type_id = match label {
        "terminal"
        | "clients connected"
        | "streams active"
        | "streams retiring"
        | "stream leases live"
        | "driver pid"
        | "hand-over entries held"
        | "spare reservations in use"
        | "positions epoch"
        | LOANS_OUTSTANDING
        | SLOTS_QUARANTINED => TYPE_GAUGE,
        "driver started at" | "conductor duty at" | "positions sampled at" => TYPE_TIMESTAMP,
        _ => TYPE_EVENTS,
    };
    metadata.type_id == type_id && keys == CounterKeys::DRIVER
}

/// Snapshot of the driver's own counters keyed by label: its event counts, the
/// gauges and timestamps that the monitor reads, and the positions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CounterSnapshot {
    /// Allocated cells keyed by UTF-8 label.
    pub cells: BTreeMap<String, CounterCell>,
}

impl CounterSnapshot {
    /// Reads the allocated cells of these counters from `reader`.
    #[must_use]
    pub fn capture(reader: &CountersReader) -> Self {
        let mut cells = BTreeMap::new();
        for index in 0..reader.capacity() {
            if let CellRead::Allocated {
                metadata, value, ..
            } = reader.read(index)
                && let Ok(label) = std::str::from_utf8(metadata.label())
                && is_the_drivers(&metadata, label)
            {
                cells.insert(
                    label.to_string(),
                    CounterCell {
                        type_id: metadata.type_id,
                        value,
                    },
                );
            }
        }
        Self { cells }
    }

    /// Reads the value for `label` when present.
    #[must_use]
    pub fn value(&self, label: &str) -> Option<u64> {
        self.cells.get(label).map(|cell| cell.value)
    }

    /// Returns the first subscriber position cell value when present.
    #[must_use]
    pub fn subscriber_position(&self) -> Option<(&str, u64)> {
        self.cells
            .iter()
            .find(|(label, _)| label.starts_with(SUBSCRIBER_POSITION_PREFIX))
            .map(|(label, cell)| (label.as_str(), cell.value))
    }
}

/// Exact final message, byte and digest totals reported by publisher and
/// subscriber after quiescent drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalTotals {
    /// Total messages accepted by the publisher.
    pub accepted: u64,
    /// Total verified messages received by the subscriber.
    pub received: u64,
    /// Total payload bytes accepted by the publisher.
    pub bytes_accepted: u64,
    /// Total verified payload bytes received by the subscriber.
    pub bytes_received: u64,
    /// Rolling digest computed by the publisher.
    pub publisher_digest: u64,
    /// Rolling digest computed by the subscriber.
    pub subscriber_digest: u64,
}

/// Validates that quiescent publisher and subscriber final totals are non-zero
/// and agree on message count, payload byte count and rolling digest.
///
/// # Errors
///
/// Returns a failing [`Verdict`] with rule `zero_messages`, `count_mismatch`,
/// `byte_mismatch` or `digest_mismatch`.
pub fn validate_final_totals(totals: &FinalTotals) -> Result<(), Verdict> {
    if totals.accepted == 0 {
        return Err(Verdict::Fail {
            rule: "zero_messages",
            detail: "no messages were accepted during the soak run".to_string(),
        });
    }
    if totals.received != totals.accepted {
        return Err(Verdict::Fail {
            rule: "count_mismatch",
            detail: format!(
                "received {} did not equal accepted {}",
                totals.received, totals.accepted
            ),
        });
    }
    if totals.bytes_received != totals.bytes_accepted {
        return Err(Verdict::Fail {
            rule: "byte_mismatch",
            detail: format!(
                "received {} bytes did not equal accepted {} bytes",
                totals.bytes_received, totals.bytes_accepted
            ),
        });
    }
    if totals.subscriber_digest != totals.publisher_digest {
        return Err(Verdict::Fail {
            rule: "digest_mismatch",
            detail: format!(
                "subscriber digest 0x{:016x} differed from publisher digest 0x{:016x}",
                totals.subscriber_digest, totals.publisher_digest
            ),
        });
    }
    Ok(())
}

/// Client-side health counters collected at the end of a soak run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientStats {
    /// Grants released after request timeout.
    pub late_grants_released: u64,
    /// Failed publication release attempts.
    pub publication_releases_failed: u64,
    /// Failed subscription release attempts.
    pub subscription_releases_failed: u64,
    /// Releases still pending at the end of the run.
    pub pending_releases: usize,
    /// Network images refused.
    pub images_refused: u64,
    /// Network image changes lost.
    pub image_changes_lost: u64,
}

impl ClientStats {
    /// Verifies that every client-side error counter is zero.
    ///
    /// # Errors
    ///
    /// Returns a failing [`Verdict`] naming the first non-zero counter.
    pub fn check_zero(&self, role: &str) -> Result<(), Verdict> {
        let checks = [
            ("late_grants_released", self.late_grants_released),
            (
                "publication_releases_failed",
                self.publication_releases_failed,
            ),
            (
                "subscription_releases_failed",
                self.subscription_releases_failed,
            ),
            (
                "pending_releases",
                u64::try_from(self.pending_releases).unwrap_or(u64::MAX),
            ),
            ("images_refused", self.images_refused),
            ("image_changes_lost", self.image_changes_lost),
        ];
        for (name, value) in checks {
            if value != 0 {
                return Err(Verdict::Fail {
                    rule: "client_stats",
                    detail: format!("{role} {name} was {value} expected 0"),
                });
            }
        }
        Ok(())
    }
}

/// Bounded per-process resource tracker using O(1) memory across long runs.
#[derive(Debug, Clone)]
struct PidResourceTracker {
    baseline_fd: Option<u64>,
    baseline_threads: Option<u64>,
    fd_samples: u64,
    thread_samples: u64,
    rss_first: Option<u64>,
    rss_last: Option<u64>,
    rss_max: Option<u64>,
    first_window: Vec<u64>,
    last_window: VecDeque<u64>,
    // Online ordinary least-squares accumulators for (elapsed_secs, rss_bytes).
    points: u64,
    sum_x: f64,
    sum_y: f64,
    sum_xx: f64,
    sum_xy: f64,
}

impl PidResourceTracker {
    fn new() -> Self {
        Self {
            baseline_fd: None,
            baseline_threads: None,
            fd_samples: 0,
            thread_samples: 0,
            rss_first: None,
            rss_last: None,
            rss_max: None,
            first_window: Vec::with_capacity(RSS_WINDOW_SAMPLES),
            last_window: VecDeque::with_capacity(RSS_WINDOW_SAMPLES),
            points: 0,
            sum_x: 0.0,
            sum_y: 0.0,
            sum_xx: 0.0,
            sum_xy: 0.0,
        }
    }

    fn record_post_warmup(
        &mut self,
        elapsed_secs: f64,
        sample: &ProcessResources,
        rss_slack_bytes: u64,
        required: RequiredResourceMetrics,
    ) -> Result<(), Verdict> {
        if let Some(fd) = sample.fd_count {
            self.fd_samples = self.fd_samples.saturating_add(1);
            match self.baseline_fd {
                None => self.baseline_fd = Some(fd),
                Some(base) if fd != base => {
                    return Err(Verdict::Fail {
                        rule: "fd_growth",
                        detail: format!(
                            "pid {} descriptor count changed from {} to {}",
                            sample.pid, base, fd
                        ),
                    });
                }
                Some(_) => {}
            }
        } else if required.fd_count {
            return Err(Verdict::Invalid {
                detail: format!("pid {} missing required fd_count reading", sample.pid),
            });
        }

        if let Some(threads) = sample.threads {
            self.thread_samples = self.thread_samples.saturating_add(1);
            match self.baseline_threads {
                None => self.baseline_threads = Some(threads),
                Some(base) if threads != base => {
                    return Err(Verdict::Fail {
                        rule: "thread_growth",
                        detail: format!(
                            "pid {} thread count changed from {} to {}",
                            sample.pid, base, threads
                        ),
                    });
                }
                Some(_) => {}
            }
        } else if required.threads {
            return Err(Verdict::Invalid {
                detail: format!("pid {} missing required threads reading", sample.pid),
            });
        }

        if let Some(rss) = sample.rss_bytes {
            if self.rss_first.is_none() {
                self.rss_first = Some(rss);
            }
            self.rss_last = Some(rss);
            self.rss_max = Some(self.rss_max.map_or(rss, |m| m.max(rss)));

            if self.first_window.len() < RSS_WINDOW_SAMPLES {
                self.first_window.push(rss);
            }
            if self.last_window.len() == RSS_WINDOW_SAMPLES {
                let _ = self.last_window.pop_front();
            }
            self.last_window.push_back(rss);

            self.points = self.points.saturating_add(1);
            let y = rss as f64;
            self.sum_x += elapsed_secs;
            self.sum_y += y;
            self.sum_xx += elapsed_secs * elapsed_secs;
            self.sum_xy += elapsed_secs * y;

            if let Some((first_med, last_med)) = self.rss_window_medians()
                && let Some(growth) = last_med.checked_sub(first_med)
                && growth > rss_slack_bytes
            {
                return Err(Verdict::Fail {
                    rule: "rss_growth",
                    detail: format!(
                        "pid {} rss median grew by {} bytes above slack {} bytes",
                        sample.pid, growth, rss_slack_bytes
                    ),
                });
            }
        } else if required.rss_bytes {
            return Err(Verdict::Invalid {
                detail: format!("pid {} missing required rss_bytes reading", sample.pid),
            });
        }

        Ok(())
    }

    /// Medians of the first and last RSS windows, or `None` before the second
    /// reading. The windows are disjoint: identical windows would hide any
    /// growth in a run with few post-warmup samples.
    fn rss_window_medians(&mut self) -> Option<(u64, u64)> {
        let half = usize::try_from(self.points / 2).unwrap_or(usize::MAX);
        let window = half.min(RSS_WINDOW_SAMPLES);
        let first = self.first_window.get(..window)?;
        let last = self.last_window.make_contiguous();
        let last = last.get(last.len().checked_sub(window)?..)?;
        Some((median_u64(first)?, median_u64(last)?))
    }

    fn has_required_readings(
        &self,
        pid: u32,
        required: RequiredResourceMetrics,
    ) -> Result<(), Verdict> {
        if required.rss_bytes && self.points < MIN_POST_WARMUP_READINGS {
            return Err(Verdict::Invalid {
                detail: format!(
                    "pid {pid} had {} post-warmup rss_bytes readings; minimum required is {MIN_POST_WARMUP_READINGS}",
                    self.points
                ),
            });
        }
        if required.fd_count && self.fd_samples < MIN_POST_WARMUP_READINGS {
            return Err(Verdict::Invalid {
                detail: format!(
                    "pid {pid} had {} post-warmup fd_count readings; minimum required is {MIN_POST_WARMUP_READINGS}",
                    self.fd_samples
                ),
            });
        }
        if required.threads && self.thread_samples < MIN_POST_WARMUP_READINGS {
            return Err(Verdict::Invalid {
                detail: format!(
                    "pid {pid} had {} post-warmup threads readings; minimum required is {MIN_POST_WARMUP_READINGS}",
                    self.thread_samples
                ),
            });
        }
        Ok(())
    }

    fn slope_bytes_per_sec(&self) -> Option<f64> {
        if self.points < 2 {
            return None;
        }
        let n = self.points as f64;
        let den = n * self.sum_xx - self.sum_x * self.sum_x;
        if den.abs() <= f64::EPSILON {
            return None;
        }
        Some((n * self.sum_xy - self.sum_x * self.sum_y) / den)
    }
}

/// Summary of RSS behavior across tracked processes.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ResourceSummary {
    /// First post-warmup RSS reading in bytes (sum across tracked pids).
    pub rss_first_bytes: Option<u64>,
    /// Last post-warmup RSS reading in bytes (sum across tracked pids).
    pub rss_last_bytes: Option<u64>,
    /// Maximum post-warmup RSS reading in bytes (sum of per-pid maxima).
    pub rss_max_bytes: Option<u64>,
    /// Linear slope of RSS in bytes per second for the primary process.
    pub rss_slope_bytes_per_sec: Option<f64>,
}

/// Configuration parameters for [`MonitorState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorConfig {
    /// Configured stream term length in bytes.
    pub term_length: u32,
    /// Expected sampling interval.
    pub sample_interval: Duration,
    /// Warmup duration before resource gates activate.
    pub warmup: Duration,
    /// Maximum allowed post-warmup RSS median growth in bytes.
    pub rss_slack_bytes: u64,
    /// Resource metrics expected to be readable on this host.
    pub required_metrics: RequiredResourceMetrics,
}

/// Input bundle for one monitoring sample.
#[derive(Debug, Clone)]
pub struct SampleInput<'a> {
    /// Elapsed monotonic time since monitoring started.
    pub elapsed: Duration,
    /// Monotonic time delta since the previous sample.
    pub mono_delta: Duration,
    /// Signed wall-clock delta in milliseconds since the previous sample.
    pub wall_delta_ms: i128,
    /// Current driver counter snapshot.
    pub counters: &'a CounterSnapshot,
    /// Per-process resource readings at this sample.
    pub resources: &'a [ProcessResources],
}

/// Progress idle durations and counters checked on every monitor loop tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallCheckInput<'a> {
    /// Mode prefix for stall messages (`""` for embedded, `"ipc "` for IPC).
    pub mode_prefix: &'a str,
    /// Monotonic time elapsed since the last sample anchor.
    pub mono_delta: Duration,
    /// Signed wall-clock delta in milliseconds since the last sample anchor.
    pub wall_delta_ms: i128,
    /// Time since publisher last advanced `accepted`.
    pub pub_idle: Duration,
    /// Time since subscriber last advanced `received`.
    pub sub_idle: Duration,
    /// Configured stall timeout.
    pub stall_timeout: Duration,
    /// Latest accepted message count.
    pub accepted: u64,
    /// Latest received message count.
    pub received: u64,
}

/// Maximum bounded retries when a diagnostic ring scan stops busy before
/// surfacing a failure.
const MAX_DIAG_BUSY_RETRIES: u32 = 8;

/// Tracks `ErrorLogReader` and `LossReportReader` cursors from sequence 0 for
/// a fresh soak run without draining history, refuses overwritten history or
/// unreadable/busy scan stops, and latches the first failure so an earlier
/// error verdict retains its cause.
#[derive(Debug, Clone)]
pub struct DiagnosticMonitor {
    error_log: ErrorLogReader,
    error_cursor: u64,
    loss_report: LossReportReader,
    loss_cursor: u64,
    latched: Option<Verdict>,
}

impl DiagnosticMonitor {
    /// Creates a diagnostic monitor starting at cursor 0 for both rings.
    #[must_use]
    pub const fn new(error_log: ErrorLogReader, loss_report: LossReportReader) -> Self {
        Self {
            error_log,
            error_cursor: 0,
            loss_report,
            loss_cursor: 0,
            latched: None,
        }
    }

    /// Current error-log reader cursor.
    #[must_use]
    pub const fn error_cursor(&self) -> u64 {
        self.error_cursor
    }

    /// Current loss-report reader cursor.
    #[must_use]
    pub const fn loss_cursor(&self) -> u64 {
        self.loss_cursor
    }

    /// Latched verdict if an earlier check already failed.
    #[must_use]
    pub const fn latched_verdict(&self) -> Option<&Verdict> {
        self.latched.as_ref()
    }

    fn latch(&mut self, verdict: Verdict) -> Result<(), Verdict> {
        if let Some(earlier) = &self.latched {
            return Err(earlier.clone());
        }
        self.latched = Some(verdict.clone());
        Err(verdict)
    }

    /// Scans both diagnostic rings from their current cursors.
    ///
    /// # Errors
    ///
    /// Returns the latched earlier [`Verdict`] if a previous check already
    /// failed, or a new failing [`Verdict`] if either ring recorded an event,
    /// overwrote unread history, or stopped busy/overwritten during scan.
    pub fn check(&mut self) -> Result<(), Verdict> {
        if let Some(earlier) = &self.latched {
            return Err(earlier.clone());
        }

        let mut error_seen: Option<String> = None;
        let mut err_scan = self.error_log.scan(&mut self.error_cursor, |rec| {
            if error_seen.is_none() {
                error_seen = Some(format!(
                    "code {} source {} message {}",
                    rec.code, rec.source, rec.message
                ));
            }
        });
        for _ in 0..MAX_DIAG_BUSY_RETRIES {
            if err_scan.overwritten > 0
                || error_seen.is_some()
                || err_scan.delivered > 0
                || err_scan.stopped != Some(ScanStop::Busy)
            {
                break;
            }
            std::thread::yield_now();
            err_scan = self.error_log.scan(&mut self.error_cursor, |rec| {
                if error_seen.is_none() {
                    error_seen = Some(format!(
                        "code {} source {} message {}",
                        rec.code, rec.source, rec.message
                    ));
                }
            });
        }

        if err_scan.overwritten > 0 {
            let detail = match error_seen {
                Some(first) => format!(
                    "error log overwrote {} records before first retained ({first})",
                    err_scan.overwritten
                ),
                None => format!("error log overwrote {} records", err_scan.overwritten),
            };
            return self.latch(Verdict::Fail {
                rule: "error_log",
                detail,
            });
        }
        if let Some(first) = error_seen {
            return self.latch(Verdict::Fail {
                rule: "error_log",
                detail: first,
            });
        }
        if err_scan.delivered > 0 {
            return self.latch(Verdict::Fail {
                rule: "error_log",
                detail: format!("error log delivered {} records", err_scan.delivered),
            });
        }
        if let Some(stop) = err_scan.stopped {
            let detail = match stop {
                ScanStop::Overwritten => "error log record overwritten during scan".to_string(),
                ScanStop::Busy => "error log scan stopped busy before end of ring".to_string(),
            };
            return self.latch(Verdict::Fail {
                rule: "error_log",
                detail,
            });
        }

        let mut loss_seen: Option<String> = None;
        let mut loss_scan = self.loss_report.scan(&mut self.loss_cursor, |seq, rec| {
            if loss_seen.is_none() {
                loss_seen = Some(format!(
                    "seq {seq} kind {} reason {} lane {}",
                    rec.kind, rec.reason, rec.lane
                ));
            }
        });
        for _ in 0..MAX_DIAG_BUSY_RETRIES {
            if loss_scan.overwritten > 0
                || loss_seen.is_some()
                || loss_scan.delivered > 0
                || loss_scan.stopped != Some(ScanStop::Busy)
            {
                break;
            }
            std::thread::yield_now();
            loss_scan = self.loss_report.scan(&mut self.loss_cursor, |seq, rec| {
                if loss_seen.is_none() {
                    loss_seen = Some(format!(
                        "seq {seq} kind {} reason {} lane {}",
                        rec.kind, rec.reason, rec.lane
                    ));
                }
            });
        }

        if loss_scan.overwritten > 0 {
            let detail = match loss_seen {
                Some(first) => format!(
                    "loss report overwrote {} records before first retained ({first})",
                    loss_scan.overwritten
                ),
                None => format!("loss report overwrote {} records", loss_scan.overwritten),
            };
            return self.latch(Verdict::Fail {
                rule: "loss_report",
                detail,
            });
        }
        if let Some(first) = loss_seen {
            return self.latch(Verdict::Fail {
                rule: "loss_report",
                detail: first,
            });
        }
        if loss_scan.delivered > 0 {
            return self.latch(Verdict::Fail {
                rule: "loss_report",
                detail: format!("loss report delivered {} records", loss_scan.delivered),
            });
        }
        if let Some(stop) = loss_scan.stopped {
            let detail = match stop {
                ScanStop::Overwritten => "loss report record overwritten during scan".to_string(),
                ScanStop::Busy => "loss report scan stopped busy before end of ring".to_string(),
            };
            return self.latch(Verdict::Fail {
                rule: "loss_report",
                detail,
            });
        }

        Ok(())
    }
}

/// Stateful invariant monitor for counters, clocks and process resources.
#[derive(Debug, Clone)]
pub struct MonitorState {
    config: MonitorConfig,
    baseline: CounterSnapshot,
    previous: CounterSnapshot,
    trackers: BTreeMap<u32, PidResourceTracker>,
    samples_checked: u64,
}

impl MonitorState {
    /// Creates a new monitor from the post-setup baseline counter snapshot.
    ///
    /// # Errors
    ///
    /// Returns a failing [`Verdict`] if any required counter label is missing
    /// or any zero-set counter is already non-zero at baseline, or if more
    /// slots are quarantined than [`MAX_QUARANTINED_SLOTS`].
    pub fn new(config: MonitorConfig, baseline: CounterSnapshot) -> Result<Self, Verdict> {
        check_zero_counters(&baseline)?;
        check_quarantined(&baseline)?;
        check_required_labels(&baseline)?;
        Ok(Self {
            config,
            previous: baseline.clone(),
            baseline,
            trackers: BTreeMap::new(),
            samples_checked: 0,
        })
    }

    /// Number of periodic samples checked so far.
    #[must_use]
    pub const fn samples_checked(&self) -> u64 {
        self.samples_checked
    }

    /// Configured periodic sampling interval.
    #[must_use]
    pub const fn sample_interval(&self) -> Duration {
        self.config.sample_interval
    }

    /// Evaluates one sample against clock, counter and resource invariants.
    ///
    /// # Errors
    ///
    /// Returns the first violated [`Verdict`].
    pub fn observe(&mut self, input: &SampleInput<'_>) -> Result<(), Verdict> {
        self.check_clocks(input.mono_delta, input.wall_delta_ms)?;
        check_zero_counters(input.counters)?;
        self.check_event_monotonicity(input.counters)?;
        self.check_baseline_counters(input.counters)?;
        check_in_flight_gauges(input.counters)?;
        self.check_liveness_and_positions(input.counters)?;

        if input.elapsed >= self.config.warmup {
            let needs_any = self.config.required_metrics.rss_bytes
                || self.config.required_metrics.fd_count
                || self.config.required_metrics.threads;
            if needs_any && input.resources.is_empty() {
                return Err(Verdict::Invalid {
                    detail: "post-warmup sample contained no process resource readings".to_string(),
                });
            }
            let elapsed_secs = input.elapsed.as_secs_f64();
            for res in input.resources {
                let tracker = self
                    .trackers
                    .entry(res.pid)
                    .or_insert_with(PidResourceTracker::new);
                tracker.record_post_warmup(
                    elapsed_secs,
                    res,
                    self.config.rss_slack_bytes,
                    self.config.required_metrics,
                )?;
            }
        }

        self.previous = input.counters.clone();
        self.samples_checked = self.samples_checked.saturating_add(1);
        Ok(())
    }

    /// Verifies that enough samples and post-warmup resource readings were
    /// collected so a passing verdict is never vacuous.
    ///
    /// # Errors
    ///
    /// Returns [`Verdict::Invalid`] when fewer than [`MIN_REQUIRED_SAMPLES`]
    /// were observed or any expected process has fewer than
    /// [`MIN_POST_WARMUP_READINGS`] of a required resource metric.
    pub fn check_completeness(&self, expected_pids: &[u32]) -> Result<(), Verdict> {
        if self.samples_checked < MIN_REQUIRED_SAMPLES {
            return Err(Verdict::Invalid {
                detail: format!(
                    "only {} samples observed; minimum required is {MIN_REQUIRED_SAMPLES}",
                    self.samples_checked
                ),
            });
        }
        let needs_any = self.config.required_metrics.rss_bytes
            || self.config.required_metrics.fd_count
            || self.config.required_metrics.threads;
        if needs_any {
            for &pid in expected_pids {
                let Some(tracker) = self.trackers.get(&pid) else {
                    return Err(Verdict::Invalid {
                        detail: format!("pid {pid} had no post-warmup resource readings"),
                    });
                };
                tracker.has_required_readings(pid, self.config.required_metrics)?;
            }
        }
        Ok(())
    }

    /// Checks end-of-run invariants after the subscriber has drained and before
    /// handles are dropped.
    ///
    /// # Errors
    ///
    /// Returns a failing or invalid [`Verdict`] if sampling was incomplete,
    /// drain did not reach `stream head`, reclamation did not occur, or
    /// bounded gauges did not settle.
    pub fn check_end(
        &self,
        final_snapshot: &CounterSnapshot,
        expected_pids: &[u32],
    ) -> Result<u64, Verdict> {
        self.check_completeness(expected_pids)?;
        check_zero_counters(final_snapshot)?;
        check_quarantined(final_snapshot)?;
        self.check_quarantine_explained(final_snapshot)?;
        self.check_event_monotonicity(final_snapshot)?;
        self.check_baseline_counters(final_snapshot)?;

        for label in END_BASELINE_COUNTERS {
            let base = require_value(&self.baseline, label)?;
            let cur = require_value(final_snapshot, label)?;
            if cur != base {
                return Err(Verdict::Fail {
                    rule: "gauge_not_at_baseline",
                    detail: format!("counter {label} ended at {cur} expected baseline {base}"),
                });
            }
        }

        // The exclusive publication holds one standing write loan until dropped.
        let loans = require_value(final_snapshot, LOANS_OUTSTANDING)?;
        if loans > MAX_QUIESCENT_LOANS {
            return Err(Verdict::Fail {
                rule: "gauge_not_at_baseline",
                detail: format!(
                    "counter {LOANS_OUTSTANDING} ended at {loans} expected at most {MAX_QUIESCENT_LOANS}"
                ),
            });
        }

        // Subscriber position must have caught up to stream head with no unread tail.
        let head = require_value(final_snapshot, "stream head")?;
        let (_, sub_pos) = require_subscriber_position(final_snapshot)?;
        if sub_pos != head {
            return Err(Verdict::Fail {
                rule: "drain_incomplete",
                detail: format!("subscriber position {sub_pos} did not equal stream head {head}"),
            });
        }

        let base_floor = require_value(&self.baseline, "stream floor")?;
        let end_floor = require_value(final_snapshot, "stream floor")?;
        let Some(floor_delta) = end_floor.checked_sub(base_floor) else {
            return Err(Verdict::Fail {
                rule: "position_regressed",
                detail: format!("stream floor regressed from {base_floor} to {end_floor}"),
            });
        };
        if floor_delta == 0 {
            return Err(Verdict::Fail {
                rule: "no_term_reclamation",
                detail: format!("stream floor did not advance from {base_floor} over the run"),
            });
        }
        Ok(floor_delta)
    }

    /// Summarizes post-warmup RSS statistics across tracked processes.
    #[must_use]
    pub fn resource_summary(&self, primary_pid: u32) -> ResourceSummary {
        let mut rss_first = 0u64;
        let mut rss_last = 0u64;
        let mut rss_max = 0u64;
        let mut any_rss = false;

        for tracker in self.trackers.values() {
            if let Some(first) = tracker.rss_first {
                rss_first = rss_first.saturating_add(first);
                any_rss = true;
            }
            if let Some(last) = tracker.rss_last {
                rss_last = rss_last.saturating_add(last);
            }
            if let Some(max) = tracker.rss_max {
                rss_max = rss_max.saturating_add(max);
            }
        }

        let slope = self
            .trackers
            .get(&primary_pid)
            .and_then(PidResourceTracker::slope_bytes_per_sec);

        ResourceSummary {
            rss_first_bytes: any_rss.then_some(rss_first),
            rss_last_bytes: any_rss.then_some(rss_last),
            rss_max_bytes: any_rss.then_some(rss_max),
            rss_slope_bytes_per_sec: slope,
        }
    }

    /// Checks sampler clock continuity before progress stall deadlines.
    ///
    /// A sampler clock gap or wall-clock discontinuity is classified as
    /// [`Verdict::Invalid`] before ordinary progress stalls, while preserving
    /// [`Verdict::Stall`] when clocks are continuous.
    ///
    /// # Errors
    ///
    /// Returns [`Verdict::Invalid`] on clock gap or discontinuity, or
    /// [`Verdict::Stall`] when publisher or subscriber progress exceeds
    /// `stall_timeout` under continuous clocks.
    pub fn check_tick_clocks_and_stalls(&self, input: &StallCheckInput<'_>) -> Result<(), Verdict> {
        self.check_clocks(input.mono_delta, input.wall_delta_ms)?;
        if input.pub_idle > input.stall_timeout {
            return Err(Verdict::Stall {
                detail: format!(
                    "{}publisher stalled at {} accepted messages for over {} ms",
                    input.mode_prefix,
                    input.accepted,
                    input.stall_timeout.as_millis()
                ),
            });
        }
        if input.sub_idle > input.stall_timeout {
            return Err(Verdict::Stall {
                detail: format!(
                    "{}subscriber stalled at {} received messages for over {} ms",
                    input.mode_prefix,
                    input.received,
                    input.stall_timeout.as_millis()
                ),
            });
        }
        Ok(())
    }

    /// Validates monotonic sampler continuity and wall-clock agreement.
    ///
    /// # Errors
    ///
    /// Returns [`Verdict::Invalid`] when `mono_delta` exceeds the sampler gap
    /// bound or `wall_delta_ms` steps backwards or diverges from `mono_delta`.
    pub fn check_clocks(&self, mono_delta: Duration, wall_delta_ms: i128) -> Result<(), Verdict> {
        let triple_interval = self
            .config
            .sample_interval
            .saturating_mul(3)
            .max(Duration::from_secs(2));
        if mono_delta > triple_interval {
            return Err(Verdict::Invalid {
                detail: format!(
                    "sampler gap of {} ms exceeded bound {} ms",
                    mono_delta.as_millis(),
                    triple_interval.as_millis()
                ),
            });
        }

        let mono_ms = i128::try_from(mono_delta.as_millis()).unwrap_or(i128::MAX);
        let divergence_bound_ms = i128::try_from(
            self.config
                .sample_interval
                .saturating_mul(3)
                .max(Duration::from_secs(5))
                .as_millis(),
        )
        .unwrap_or(i128::MAX);
        let diff_ms = wall_delta_ms.saturating_sub(mono_ms).saturating_abs();
        if wall_delta_ms < -5_000 || diff_ms > divergence_bound_ms {
            return Err(Verdict::Invalid {
                detail: format!(
                    "wall clock delta {wall_delta_ms} ms diverged from monotonic delta {mono_ms} ms"
                ),
            });
        }

        Ok(())
    }

    /// Fails a slot quarantined at the end that the publication's standing
    /// loan does not explain, such as one that is never cleaned.
    ///
    /// The loan stays on a drained term only while the stream head is at that
    /// term's end. Under traffic the gauge and the head are not read at the
    /// same instant, so this is a check of the end alone.
    fn check_quarantine_explained(&self, snapshot: &CounterSnapshot) -> Result<(), Verdict> {
        let slots = require_value(snapshot, SLOTS_QUARANTINED)?;
        let head = require_value(snapshot, "stream head")?;
        if slots != 0 && !head.is_multiple_of(u64::from(self.config.term_length)) {
            return Err(Verdict::Fail {
                rule: "gauge_not_at_baseline",
                detail: format!(
                    "counter {SLOTS_QUARANTINED} ended at {slots} with stream head {head} inside a term"
                ),
            });
        }
        Ok(())
    }

    fn check_event_monotonicity(&self, current: &CounterSnapshot) -> Result<(), Verdict> {
        for (label, prev_cell) in &self.previous.cells {
            if prev_cell.type_id == TYPE_EVENTS
                && let Some(cur_cell) = current.cells.get(label)
                && cur_cell.value < prev_cell.value
            {
                return Err(Verdict::Fail {
                    rule: "event_counter_decreased",
                    detail: format!(
                        "event counter {label} decreased from {} to {}",
                        prev_cell.value, cur_cell.value
                    ),
                });
            }
        }
        Ok(())
    }

    fn check_baseline_counters(&self, current: &CounterSnapshot) -> Result<(), Verdict> {
        for label in BASELINE_COUNTERS {
            let base = require_value(&self.baseline, label)?;
            let cur = require_value(current, label)?;
            if cur != base {
                return Err(Verdict::Fail {
                    rule: "baseline_counter_changed",
                    detail: format!("counter {label} changed from baseline {base} to {cur}"),
                });
            }
        }
        Ok(())
    }

    fn check_liveness_and_positions(&self, current: &CounterSnapshot) -> Result<(), Verdict> {
        for label in ADVANCING_TIMESTAMPS {
            let prev = require_value(&self.previous, label)?;
            let cur = require_value(current, label)?;
            if cur <= prev {
                return Err(Verdict::Fail {
                    rule: "frozen_counter",
                    detail: format!("timestamp counter {label} did not advance past {prev}"),
                });
            }
        }

        let prev_epoch = require_value(&self.previous, "positions epoch")?;
        let cur_epoch = require_value(current, "positions epoch")?;
        if cur_epoch < prev_epoch {
            return Err(Verdict::Fail {
                rule: "position_regressed",
                detail: format!("positions epoch regressed from {prev_epoch} to {cur_epoch}"),
            });
        }

        for label in MONOTONE_POSITIONS {
            let prev = require_value(&self.previous, label)?;
            let cur = require_value(current, label)?;
            if cur < prev {
                return Err(Verdict::Fail {
                    rule: "position_regressed",
                    detail: format!("position counter {label} regressed from {prev} to {cur}"),
                });
            }
        }

        let (_, prev_sub) = require_subscriber_position(&self.previous)?;
        let (sub_label, cur_sub) = require_subscriber_position(current)?;
        if cur_sub < prev_sub {
            return Err(Verdict::Fail {
                rule: "position_regressed",
                detail: format!("{sub_label} regressed from {prev_sub} to {cur_sub}"),
            });
        }

        let head = require_value(current, "stream head")?;
        let window_bound = u64::from(self.config.term_length).saturating_mul(2);
        let lag = head.saturating_sub(cur_sub);
        if lag > window_bound {
            return Err(Verdict::Fail {
                rule: "window_exceeded",
                detail: format!(
                    "head minus subscriber position {lag} exceeded bound {window_bound}"
                ),
            });
        }

        Ok(())
    }
}

fn require_value(snapshot: &CounterSnapshot, label: &str) -> Result<u64, Verdict> {
    snapshot.value(label).ok_or_else(|| Verdict::Fail {
        rule: "missing_counter",
        detail: format!("required counter {label} was absent from snapshot"),
    })
}

fn require_subscriber_position(snapshot: &CounterSnapshot) -> Result<(&str, u64), Verdict> {
    snapshot.subscriber_position().ok_or_else(|| Verdict::Fail {
        rule: "missing_counter",
        detail: "required subscriber position counter was absent from snapshot".to_string(),
    })
}

fn check_required_labels(snapshot: &CounterSnapshot) -> Result<(), Verdict> {
    for label in BASELINE_COUNTERS
        .iter()
        .chain(END_BASELINE_COUNTERS.iter())
        .chain(ADVANCING_TIMESTAMPS.iter())
        .chain(MONOTONE_POSITIONS.iter())
    {
        let _ = require_value(snapshot, label)?;
    }
    let _ = require_value(snapshot, LOANS_OUTSTANDING)?;
    let _ = require_value(snapshot, "positions epoch")?;
    let _ = require_subscriber_position(snapshot)?;
    Ok(())
}

fn check_quarantined(snapshot: &CounterSnapshot) -> Result<(), Verdict> {
    let slots = require_value(snapshot, SLOTS_QUARANTINED)?;
    if slots > MAX_QUARANTINED_SLOTS {
        return Err(Verdict::Fail {
            rule: "gauge_out_of_bounds",
            detail: format!(
                "counter {SLOTS_QUARANTINED} was {slots} exceeding bound {MAX_QUARANTINED_SLOTS}"
            ),
        });
    }
    Ok(())
}

fn check_in_flight_gauges(snapshot: &CounterSnapshot) -> Result<(), Verdict> {
    check_quarantined(snapshot)?;
    let loans = require_value(snapshot, LOANS_OUTSTANDING)?;
    if loans > MAX_IN_FLIGHT_LOANS {
        return Err(Verdict::Fail {
            rule: "gauge_out_of_bounds",
            detail: format!(
                "counter {LOANS_OUTSTANDING} was {loans} exceeding bound {MAX_IN_FLIGHT_LOANS}"
            ),
        });
    }
    Ok(())
}

fn check_zero_counters(snapshot: &CounterSnapshot) -> Result<(), Verdict> {
    for label in ZERO_COUNTERS {
        let value = require_value(snapshot, label)?;
        if value != 0 {
            return Err(Verdict::Fail {
                rule: "nonzero_counter",
                detail: format!("counter {label} was {value} expected 0"),
            });
        }
    }
    Ok(())
}

/// Computes the signed wall-clock delta in milliseconds from `earlier` to `later`.
#[must_use]
pub(crate) fn signed_wall_delta_ms(earlier: SystemTime, later: SystemTime) -> i128 {
    match later.duration_since(earlier) {
        Ok(d) => i128::try_from(d.as_millis()).unwrap_or(i128::MAX),
        Err(e) => {
            let back = i128::try_from(e.duration().as_millis()).unwrap_or(i128::MAX);
            back.saturating_neg()
        }
    }
}

/// Tracks monotonic and wall-clock continuity across post-active phases
/// (`publish_end`, drain, position flush and final shutdown) using bounded
/// clock ticks so legitimately long drains do not trigger false sampler gaps
/// while host pauses and wall-clock discontinuities still invalidate the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhaseClock {
    anchor_mono: Instant,
    anchor_wall: SystemTime,
}

impl PhaseClock {
    /// Creates a phase clock anchored at the last verified sample timestamps.
    #[must_use]
    pub const fn new(anchor_mono: Instant, anchor_wall: SystemTime) -> Self {
        Self {
            anchor_mono,
            anchor_wall,
        }
    }

    /// Validates `(now_mono, now_wall)` against the current anchor using
    /// [`MonitorState::check_clocks`], advancing the anchor whenever
    /// `mono_delta` reaches `monitor.sample_interval()`.
    ///
    /// Advancing the anchor on bounded ticks prevents a legitimately long
    /// drain or shutdown from accumulating a monotonic delta above the sampler
    /// gap bound without requiring artificial traffic progress.
    ///
    /// # Errors
    ///
    /// Returns [`Verdict::Invalid`] on a sampler gap or wall-clock
    /// discontinuity.
    pub fn check_at(
        &mut self,
        monitor: &MonitorState,
        now_mono: Instant,
        now_wall: SystemTime,
    ) -> Result<(), Verdict> {
        let mono_delta = now_mono.saturating_duration_since(self.anchor_mono);
        let wall_delta_ms = signed_wall_delta_ms(self.anchor_wall, now_wall);
        monitor.check_clocks(mono_delta, wall_delta_ms)?;
        if mono_delta >= monitor.sample_interval() {
            self.anchor_mono = now_mono;
            self.anchor_wall = now_wall;
        }
        Ok(())
    }

    /// Validates the current system monotonic and wall clocks against the
    /// anchor.
    ///
    /// # Errors
    ///
    /// Returns [`Verdict::Invalid`] on a sampler gap or wall-clock
    /// discontinuity.
    pub fn check_now(&mut self, monitor: &MonitorState) -> Result<(), Verdict> {
        self.check_at(monitor, Instant::now(), SystemTime::now())
    }
}
