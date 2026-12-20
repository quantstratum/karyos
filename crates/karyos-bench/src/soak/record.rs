// SPDX-License-Identifier: Apache-2.0

//! JSONL evidence writer with RFC 8259 string escaping for functional soak
//! runs (karyos#1470).

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::env::Labels;

use super::monitor::{ResourceSummary, Verdict};
use super::resources::ProcessResources;

/// Scope statements describing what this functional soak slice covers.
pub const COVERS: [&str; 9] = [
    "embedded driver",
    "ipc between processes on linux",
    "one exclusive publication",
    "one required subscriber",
    "fragmented messages",
    "term reuse and reclamation",
    "backpressure accounting",
    "drain and byte for byte payload verification",
    "counter and resource invariants",
];

/// Scope statements describing what this functional soak slice does not cover.
pub const DOES_NOT_COVER: [&str; 13] = [
    "karyosd",
    "udp transport",
    "archive",
    "cluster",
    "c abi and language bindings",
    "concurrent publications",
    "tolerant subscribers",
    "conflation",
    "guards",
    "client churn",
    "encryption profiles",
    "operational fault exercises",
    "hardware performance qualification and separate 24h 48h and 72h ladder runs",
];

/// Escapes a Rust string into a valid JSON string literal including quotes.
#[must_use]
pub fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Formats a string slice array as a JSON array.
#[must_use]
pub fn json_string_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_string(item));
    }
    out.push(']');
    out
}

/// Formats a `u64` digest as a lowercase hex JSON string to avoid IEEE 754
/// precision loss in JSON readers.
#[must_use]
pub fn json_hex_u64(value: u64) -> String {
    format!("\"0x{value:016x}\"")
}

/// Formats an optional `u64` as a JSON number or `null`.
#[must_use]
pub fn json_opt_u64(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

/// Formats an optional finite `f64` as a JSON number or `null`.
#[must_use]
pub fn json_opt_f64(value: Option<f64>) -> String {
    match value {
        Some(v) if v.is_finite() => format!("{v:.3}"),
        _ => "null".to_string(),
    }
}

/// Sample semantics tag written to the header.
pub const SAMPLE_SEMANTICS: &str = "approximate";

/// Explanation of periodic sample semantics written to the header.
pub const SAMPLE_SEMANTICS_DETAIL: &str = "periodic sample fields are independent atomic reads taken near one sample instant and are not cross-comparable within a row; embedded subscriber publishes per poll batch of up to 64 messages and ipc-process child reports progress every 100 ms";

/// Summary totals semantics when both sides come from workers' exact final reports.
pub const TOTALS_COHERENT: &str = "coherent";

/// Summary totals semantics when one or both sides fell back to live atomics.
pub const TOTALS_APPROXIMATE: &str = "approximate";

/// Header fields for a soak JSONL record file.
#[derive(Debug, Clone)]
pub struct HeaderRecord<'a> {
    /// Host and environment labels.
    pub labels: &'a Labels,
    /// Build flavor string from `wire::stage::BUILD`.
    pub build_info: &'a str,
    /// Soak mode name (`embedded` or `ipc-process`).
    pub mode: &'a str,
    /// Deterministic seed.
    pub seed: u64,
    /// Requested run duration in seconds.
    pub duration_secs: f64,
    /// Configured stream term length in bytes.
    pub term_length: u32,
    /// Optional open-loop target rate in messages per second.
    pub target_rate: Option<u64>,
    /// Idle strategy name.
    pub idle_strategy: &'a str,
    /// Effective warmup duration before resource gates activate, in seconds.
    pub warmup_secs: f64,
    /// Startup timeout waiting for first delivery, in seconds.
    pub startup_timeout_secs: f64,
    /// Stall timeout in seconds.
    pub stall_secs: f64,
    /// Drain timeout after publishing ends, in seconds.
    pub drain_timeout_secs: f64,
    /// Shutdown timeout for threads and child reaping, in seconds.
    pub shutdown_timeout_secs: f64,
    /// Sampling interval in seconds.
    pub sample_interval_secs: f64,
    /// RSS slack bound in bytes.
    pub rss_slack_bytes: u64,
    /// Resource metrics unavailable on this host.
    pub unavailable_metrics: &'a [&'static str],
}

impl HeaderRecord<'_> {
    /// Renders the header as one JSONL line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"type\":\"header\",\"host\":{},\"os\":{},\"arch\":{},\"cpu\":{},\"cores\":{},\"profile\":{},\"commit\":{},\"environment\":{},\"qualification\":{},\"build_info\":{},\"mode\":{},\"seed\":{},\"duration_secs\":{:.3},\"term_length\":{},\"target_rate\":{},\"idle_strategy\":{},\"warmup_secs\":{:.3},\"startup_timeout_secs\":{:.3},\"stall_secs\":{:.3},\"drain_timeout_secs\":{:.3},\"shutdown_timeout_secs\":{:.3},\"sample_interval_secs\":{:.3},\"rss_slack_bytes\":{},\"sample_semantics\":{},\"sample_semantics_detail\":{},\"determinism\":{},\"unavailable_metrics\":{},\"covers\":{},\"does_not_cover\":{}}}",
            json_string(&self.labels.host),
            json_string(self.labels.os),
            json_string(self.labels.arch),
            json_string(&self.labels.cpu),
            self.labels.cores,
            json_string(self.labels.profile),
            json_string(&self.labels.commit),
            json_string(&self.labels.environment.to_string()),
            json_string(&self.labels.qualification),
            json_string(self.build_info),
            json_string(self.mode),
            self.seed,
            self.duration_secs,
            self.term_length,
            json_opt_u64(self.target_rate),
            json_string(self.idle_strategy),
            self.warmup_secs,
            self.startup_timeout_secs,
            self.stall_secs,
            self.drain_timeout_secs,
            self.shutdown_timeout_secs,
            self.sample_interval_secs,
            self.rss_slack_bytes,
            json_string(SAMPLE_SEMANTICS),
            json_string(SAMPLE_SEMANTICS_DETAIL),
            json_string(
                "seed fixes payload lengths and contents while timing is not deterministic"
            ),
            json_string_array(self.unavailable_metrics),
            json_string_array(&COVERS),
            json_string_array(&DOES_NOT_COVER),
        )
    }
}

/// One interval sample line written during a soak run.
///
/// Live progress counters in a sample row are independent atomic reads taken
/// adjacently near one sample instant and are not cross-comparable within a
/// row. In embedded mode the subscriber updates them per poll batch (up to 64
/// messages), and in Linux IPC mode the child reports progress every 100 ms.
#[derive(Debug, Clone)]
pub struct SampleRecord<'a> {
    /// Elapsed monotonic seconds since run start.
    pub elapsed_secs: f64,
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
    /// Achieved interval throughput in messages per second.
    pub interval_rate: f64,
    /// Cumulative `BackPressured` offer retries.
    pub back_pressured: u64,
    /// Cumulative `AdminAction` offer retries.
    pub admin_action: u64,
    /// Cumulative `NotConnected` offer retries.
    pub not_connected: u64,
    /// Current `stream head` counter when available.
    pub stream_head: Option<u64>,
    /// Current `stream floor` counter when available.
    pub stream_floor: Option<u64>,
    /// Current subscriber position counter when available.
    pub subscriber_position: Option<u64>,
    /// Per-process resource readings.
    pub resources: &'a [ProcessResources],
}

impl SampleRecord<'_> {
    /// Renders the sample as one JSONL line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut res_json = String::from("[");
        for (idx, res) in self.resources.iter().enumerate() {
            if idx > 0 {
                res_json.push(',');
            }
            let _ = write!(
                res_json,
                "{{\"pid\":{},\"rss_bytes\":{},\"hwm_bytes\":{},\"rss_anon_bytes\":{},\"rss_shmem_bytes\":{},\"fd_count\":{},\"threads\":{}}}",
                res.pid,
                json_opt_u64(res.rss_bytes),
                json_opt_u64(res.hwm_bytes),
                json_opt_u64(res.rss_anon_bytes),
                json_opt_u64(res.rss_shmem_bytes),
                json_opt_u64(res.fd_count),
                json_opt_u64(res.threads),
            );
        }
        res_json.push(']');

        format!(
            "{{\"type\":\"sample\",\"elapsed_secs\":{:.3},\"accepted\":{},\"received\":{},\"bytes_accepted\":{},\"bytes_received\":{},\"fragmented_received\":{},\"interval_rate\":{:.3},\"back_pressured\":{},\"admin_action\":{},\"not_connected\":{},\"stream_head\":{},\"stream_floor\":{},\"subscriber_position\":{},\"resources\":{}}}",
            self.elapsed_secs,
            self.accepted,
            self.received,
            self.bytes_accepted,
            self.bytes_received,
            self.fragmented_received,
            if self.interval_rate.is_finite() {
                self.interval_rate
            } else {
                0.0
            },
            self.back_pressured,
            self.admin_action,
            self.not_connected,
            json_opt_u64(self.stream_head),
            json_opt_u64(self.stream_floor),
            json_opt_u64(self.subscriber_position),
            res_json,
        )
    }
}

/// Final summary record written at the end of a soak run.
///
/// `totals` is `"coherent"` only when both publisher and subscriber totals
/// come from the workers' exact post-drain final reports, and `"approximate"`
/// when a failed or timed-out run falls back to live atomic counters.
#[derive(Debug, Clone)]
pub struct SummaryRecord<'a> {
    /// Final verdict.
    pub verdict: &'a Verdict,
    /// Whether totals and digests are `"coherent"` or `"approximate"`.
    pub totals: &'a str,
    /// Achieved run duration in seconds.
    pub achieved_duration_secs: f64,
    /// Total accepted messages.
    pub accepted: u64,
    /// Total verified received messages.
    pub received: u64,
    /// Total accepted payload bytes.
    pub bytes_accepted: u64,
    /// Total verified received payload bytes.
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
    /// Advance of `stream floor` in bytes over the run.
    pub stream_floor_delta: u64,
    /// Estimated term rotations (`bytes_accepted / term_length`).
    pub term_rotations_estimate: u64,
    /// Optional configured open-loop offered rate.
    pub offered_rate: Option<u64>,
    /// Mean achieved rate in messages per second.
    pub achieved_rate_mean: f64,
    /// Minimum observed interval throughput in messages per second.
    pub interval_rate_min: Option<f64>,
    /// Maximum observed interval throughput in messages per second.
    pub interval_rate_max: Option<f64>,
    /// Resource summary.
    pub resources: ResourceSummary,
    /// Whether this binary was compiled with `alloc-count`.
    pub alloc_count_build: bool,
    /// Resource metrics unavailable on this host.
    pub unavailable_metrics: &'a [&'static str],
}

impl SummaryRecord<'_> {
    /// Renders the summary as one JSONL line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"type\":\"summary\",\"verdict\":{},\"verdict_detail\":{},\"totals\":{},\"achieved_duration_secs\":{:.3},\"accepted\":{},\"received\":{},\"bytes_accepted\":{},\"bytes_received\":{},\"fragmented_received\":{},\"publisher_digest\":{},\"subscriber_digest\":{},\"back_pressured\":{},\"admin_action\":{},\"not_connected\":{},\"stream_floor_delta\":{},\"term_rotations_estimate\":{},\"offered_rate\":{},\"achieved_rate_mean\":{:.3},\"interval_rate_min\":{},\"interval_rate_max\":{},\"rss_first_bytes\":{},\"rss_last_bytes\":{},\"rss_max_bytes\":{},\"rss_slope_bytes_per_sec\":{},\"alloc_count_build\":{},\"unavailable_metrics\":{},\"covers\":{},\"does_not_cover\":{}}}",
            json_string(&self.verdict.code()),
            json_string(self.verdict.detail()),
            json_string(self.totals),
            self.achieved_duration_secs,
            self.accepted,
            self.received,
            self.bytes_accepted,
            self.bytes_received,
            self.fragmented_received,
            json_hex_u64(self.publisher_digest),
            json_hex_u64(self.subscriber_digest),
            self.back_pressured,
            self.admin_action,
            self.not_connected,
            self.stream_floor_delta,
            self.term_rotations_estimate,
            json_opt_u64(self.offered_rate),
            if self.achieved_rate_mean.is_finite() {
                self.achieved_rate_mean
            } else {
                0.0
            },
            json_opt_f64(self.interval_rate_min),
            json_opt_f64(self.interval_rate_max),
            json_opt_u64(self.resources.rss_first_bytes),
            json_opt_u64(self.resources.rss_last_bytes),
            json_opt_u64(self.resources.rss_max_bytes),
            json_opt_f64(self.resources.rss_slope_bytes_per_sec),
            self.alloc_count_build,
            json_string_array(self.unavailable_metrics),
            json_string_array(&COVERS),
            json_string_array(&DOES_NOT_COVER),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CommitState {
    Open,
    Committed(PathBuf),
    Failed,
}

/// Streaming JSONL file writer for one soak run.
///
/// Writes into a new same-directory `*.jsonl.partial` file while the run is in
/// progress and publishes `*.jsonl` without overwrite via `hard_link`.
/// Publication with verified file identity and directory sync is supported
/// only on Linux and macOS; unsupported targets fail closed before creating
/// any final link.
///
/// Terminal publication runs in a fixed order: write and flush the summary line
/// to `*.jsonl.partial`, flush file contents via `sync_data`, open the output
/// directory explicitly, verify `*.jsonl.partial` still matches the open staged
/// file by device and inode (never file length and never following symlinks),
/// create the non-overwriting `*.jsonl` hard link, verify the linked `*.jsonl`
/// path matches the open staged file by device and inode, flush the directory
/// entry via `sync_all` while keeping `*.jsonl.partial` intact, and finally
/// verify `*.jsonl.partial` by device and inode before best-effort removal.
///
/// # Durability, crash window, and limitations
///
/// - Publication success is distinct from best-effort partial cleanup: if the
///   process crashes after `hard_link` and before `*.jsonl.partial` is unlinked
///   (before or after directory `sync_all`), or if removing `*.jsonl.partial`
///   fails or is skipped because the staged path changed, both `*.jsonl` and
///   `*.jsonl.partial` may remain on disk. When [`Self::commit_summary`]
///   returns `Ok`, the published `*.jsonl` file is complete while any leftover
///   `*.jsonl.partial` is an uncleaned staging name and any cleanup failure or
///   skip is recorded in [`Self::cleanup_diagnostic`].
/// - If a crash occurs after `hard_link` and before directory `sync_all`
///   completes, whether `*.jsonl` survives recovery depends on the filesystem.
///   On a non-crash error during directory `sync_all`, the writer rolls back
///   only a link verified by device and inode (never following symlinks and
///   never deleting a replacement file) and leaves `*.jsonl.partial` on disk
///   as incomplete diagnostic evidence.
/// - A published `*.jsonl` summary never overrides a nonzero run result and
///   never turns a failing, stalled, timed-out or invalid run into a pass.
/// - `sync_data` and `sync_all` only request OS-level flushes and do not
///   guarantee crash durability across volatile write caches, power loss,
///   filesystem bugs or storage faults. Parent directories created externally
///   or via `create_dir_all` during [`Self::create`] are not individually
///   synced.
/// - This writer does not promise immunity to concurrent adversarial
///   modification. It assumes the run output directory is trusted and
///   exclusively controlled by the harness except for cooperative filename
///   collisions between sibling runs. Path-based device and inode checks narrow
///   accidental deletion risk but cannot eliminate filesystem TOCTOU windows
///   under concurrent adversarial modification.
#[derive(Debug)]
pub struct RecordWriter {
    dir: PathBuf,
    secs: u64,
    pid: u32,
    safe_commit: String,
    initial_attempt: u64,
    partial_path: PathBuf,
    state: CommitState,
    cleanup_diagnostic: Option<String>,
    writer: BufWriter<File>,
}

impl RecordWriter {
    /// Creates a new `<dir>/soak-<unix_secs>-<pid>[-<attempt>]-<commit>.jsonl.partial`
    /// file in `dir` without overwriting any existing file.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or partial file cannot be created.
    pub fn create(dir: &Path, commit: &str) -> Result<Self, String> {
        std::fs::create_dir_all(dir)
            .map_err(|cause| format!("create record directory {}: {cause}", dir.display()))?;
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let pid = std::process::id();
        let safe_commit: String = commit
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect();
        let safe_commit = if safe_commit.is_empty() {
            "unknown".to_string()
        } else {
            safe_commit
        };
        for attempt in 0u64..10_000 {
            let file_name = format!(
                "{}.jsonl.partial",
                record_stem(secs, pid, attempt, &safe_commit)
            );
            let partial_path = dir.join(file_name);
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&partial_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        dir: dir.to_path_buf(),
                        secs,
                        pid,
                        safe_commit,
                        initial_attempt: attempt,
                        partial_path,
                        state: CommitState::Open,
                        cleanup_diagnostic: None,
                        writer: BufWriter::new(file),
                    });
                }
                Err(cause) if cause.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(cause) => {
                    return Err(format!(
                        "open partial record file {}: {cause}",
                        partial_path.display()
                    ));
                }
            }
        }
        Err(format!(
            "exhausted unique partial record file names in {}",
            dir.display()
        ))
    }

    /// Path of the uncommitted `*.jsonl.partial` staging file.
    #[must_use]
    pub fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    /// Path of the published `*.jsonl` file after [`Self::commit_summary`]
    /// succeeds, or `None` while still partial or after a failed commit.
    #[must_use]
    pub fn committed_path(&self) -> Option<&Path> {
        match &self.state {
            CommitState::Committed(path) => Some(path.as_path()),
            CommitState::Open | CommitState::Failed => None,
        }
    }

    /// Diagnostic message recorded when post-publication best-effort cleanup
    /// of `*.jsonl.partial` failed or was skipped, or `None` if cleanup
    /// succeeded or has not run.
    #[must_use]
    pub fn cleanup_diagnostic(&self) -> Option<&str> {
        self.cleanup_diagnostic.as_deref()
    }

    /// Writes one JSONL line and flushes it to the `*.jsonl.partial` file so
    /// interrupted runs retain diagnostic history without exposing a `*.jsonl`
    /// file.
    ///
    /// # Errors
    ///
    /// Returns an error if the writer is already committed or failed, or if
    /// writing or flushing fails.
    pub fn write_line(&mut self, line: &str) -> Result<(), String> {
        match &self.state {
            CommitState::Open => {}
            CommitState::Committed(_) => {
                return Err("cannot write to an already committed record file".to_string());
            }
            CommitState::Failed => {
                return Err("cannot write to a record file after a failed commit".to_string());
            }
        }
        self.write_line_raw(line)
    }

    fn write_line_raw(&mut self, line: &str) -> Result<(), String> {
        writeln!(self.writer, "{line}")
            .and_then(|()| self.writer.flush())
            .map_err(|cause| format!("write record file {}: {cause}", self.partial_path.display()))
    }

    /// Writes the terminal summary JSONL line, syncs file contents via
    /// `sync_data`, opens the output directory, verifies staged file identity,
    /// publishes a non-overwriting `*.jsonl` hard link, verifies the linked
    /// path identity, syncs the directory via `sync_all`, and then performs
    /// identity-checked best-effort cleanup of `*.jsonl.partial`.
    ///
    /// On any write, flush, file sync, unsupported platform, directory open,
    /// identity check, publication or directory sync error, the writer
    /// transitions to a terminal failed state so neither further writes nor a
    /// second commit attempt can succeed. Any newly linked `*.jsonl` name
    /// verified to match this writer's staged file is rolled back while
    /// preserving `*.jsonl.partial` on disk as incomplete evidence.
    ///
    /// # Errors
    ///
    /// Returns an error if writing, flushing, syncing, platform validation,
    /// directory open/sync, identity verification or publication fails.
    pub fn commit_summary(&mut self, line: &str) -> Result<PathBuf, String> {
        self.commit_summary_inner(line, File::sync_data, |dir| File::open(dir), File::sync_all)
    }

    /// Like [`Self::commit_summary`], with a caller-supplied file sync step for
    /// controlled sync-failure testing.
    ///
    /// Available only under `feature = "test-hooks"`.
    ///
    /// # Errors
    ///
    /// Returns an error if writing, flushing, `sync_fn`, platform validation,
    /// directory open/sync, identity verification or publication fails.
    #[cfg(feature = "test-hooks")]
    pub fn commit_summary_with<F>(&mut self, line: &str, sync_fn: F) -> Result<PathBuf, String>
    where
        F: FnOnce(&File) -> std::io::Result<()>,
    {
        self.commit_summary_inner(line, sync_fn, |dir| File::open(dir), File::sync_all)
    }

    /// Like [`Self::commit_summary`], with caller-supplied file sync, directory
    /// open and directory sync steps for controlled failure testing.
    ///
    /// Available only under `feature = "test-hooks"`.
    ///
    /// # Errors
    ///
    /// Returns an error if writing, flushing, file sync, platform validation,
    /// directory open, identity verification, publication or directory sync
    /// fails. When directory sync fails after linking, the returned error
    /// surfaces both the primary directory sync failure and any rollback
    /// failure.
    #[cfg(feature = "test-hooks")]
    pub fn commit_summary_with_dir_sync<F, O, D>(
        &mut self,
        line: &str,
        file_sync: F,
        open_dir: O,
        dir_sync: D,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(&File) -> std::io::Result<()>,
        O: FnOnce(&Path) -> std::io::Result<File>,
        D: FnMut(&File) -> std::io::Result<()>,
    {
        self.commit_summary_inner(line, file_sync, open_dir, dir_sync)
    }

    fn commit_summary_inner<F, O, D>(
        &mut self,
        line: &str,
        file_sync: F,
        open_dir: O,
        mut dir_sync: D,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(&File) -> std::io::Result<()>,
        O: FnOnce(&Path) -> std::io::Result<File>,
        D: FnMut(&File) -> std::io::Result<()>,
    {
        match &self.state {
            CommitState::Open => {}
            CommitState::Committed(_) => {
                return Err("record file already committed".to_string());
            }
            CommitState::Failed => {
                return Err("record file commit already failed".to_string());
            }
        }
        // Latch terminal failure up front so any error path permanently closes
        // this writer against further writes or retry attempts.
        self.state = CommitState::Failed;

        self.write_line_raw(line)?;
        file_sync(self.writer.get_ref()).map_err(|cause| {
            format!("sync record file {}: {cause}", self.partial_path.display())
        })?;

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (&open_dir, &mut dir_sync);
            return Err(
                "record publication requires Linux or macOS for verified file identity and directory sync"
                    .to_string(),
            );
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let dir_file = open_dir(&self.dir).map_err(|cause| {
                format!("open record directory {}: {cause}", self.dir.display())
            })?;

            match is_same_file(self.writer.get_ref(), &self.partial_path) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "staged partial record path {} no longer refers to staged file before publication",
                        self.partial_path.display()
                    ));
                }
                Err(cause) => {
                    return Err(format!(
                        "verify staged partial record path {} before publication: {cause}",
                        self.partial_path.display()
                    ));
                }
            }

            let mut published_path = None;
            for offset in 0u64..10_000 {
                let Some(attempt) = self.initial_attempt.checked_add(offset) else {
                    break;
                };
                let final_path = self.dir.join(format!(
                    "{}.jsonl",
                    record_stem(self.secs, self.pid, attempt, &self.safe_commit)
                ));
                // `hard_link` is atomic and fails with `AlreadyExists` instead of
                // clobbering an existing `.jsonl` file, avoiding any check-then-replace race.
                match std::fs::hard_link(&self.partial_path, &final_path) {
                    Ok(()) => {
                        published_path = Some(final_path);
                        break;
                    }
                    Err(cause) if cause.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(cause) => {
                        return Err(format!(
                            "publish record file {} from {}: {cause}",
                            final_path.display(),
                            self.partial_path.display()
                        ));
                    }
                }
            }
            let Some(final_path) = published_path else {
                return Err(format!(
                    "exhausted unique final record file names in {}",
                    self.dir.display()
                ));
            };

            match is_same_file(self.writer.get_ref(), &final_path) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "published record path {} does not refer to staged file after link; rollback skipped",
                        final_path.display()
                    ));
                }
                Err(cause) => {
                    return Err(format!(
                        "verify published record path {} after link: {cause}; rollback skipped",
                        final_path.display()
                    ));
                }
            }

            if let Err(sync_err) = dir_sync(&dir_file) {
                let primary = format!(
                    "sync record directory {} after linking {}: {sync_err}",
                    self.dir.display(),
                    final_path.display()
                );
                let rollback_err = rollback_published_link(
                    self.writer.get_ref(),
                    &final_path,
                    &dir_file,
                    &mut dir_sync,
                );
                return match rollback_err {
                    Ok(()) => Err(primary),
                    Err(rb_detail) => Err(format!("{primary}; {rb_detail}")),
                };
            }

            // Publication is complete and directory-synced. Identity-checked
            // best-effort cleanup of the staging name is intentionally separate
            // and happens last.
            self.state = CommitState::Committed(final_path.clone());
            match is_same_file(self.writer.get_ref(), &self.partial_path) {
                Ok(true) => {
                    if let Err(rm_err) = std::fs::remove_file(&self.partial_path) {
                        self.cleanup_diagnostic = Some(format!(
                            "remove staged partial {} after publication failed (both links may remain): {rm_err}",
                            self.partial_path.display()
                        ));
                    }
                }
                Ok(false) => {
                    self.cleanup_diagnostic = Some(format!(
                        "cleanup skipped because staged partial {} no longer refers to staged file (both links may remain)",
                        self.partial_path.display()
                    ));
                }
                Err(meta_err) => {
                    self.cleanup_diagnostic = Some(format!(
                        "cleanup verification of staged partial {} failed (both links may remain): {meta_err}",
                        self.partial_path.display()
                    ));
                }
            }
            Ok(final_path)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_same_file(staged: &File, candidate: &Path) -> Result<bool, std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;

    let staged_meta = staged.metadata()?;
    let candidate_meta = std::fs::symlink_metadata(candidate)?;
    Ok(candidate_meta.file_type().is_file()
        && staged_meta.dev() == candidate_meta.dev()
        && staged_meta.ino() == candidate_meta.ino())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rollback_published_link<D>(
    staged: &File,
    final_path: &Path,
    dir_file: &File,
    dir_sync: &mut D,
) -> Result<(), String>
where
    D: FnMut(&File) -> std::io::Result<()>,
{
    match is_same_file(staged, final_path) {
        Ok(true) => {
            if let Err(rm_err) = std::fs::remove_file(final_path) {
                return Err(format!(
                    "rollback unlink {} also failed (both links may remain): {rm_err}",
                    final_path.display()
                ));
            }
            if let Err(rb_sync_err) = dir_sync(dir_file) {
                return Err(format!(
                    "rollback directory sync also failed: {rb_sync_err}"
                ));
            }
            Ok(())
        }
        Ok(false) => Err(format!(
            "rollback skipped because {} no longer refers to staged file (both links may remain)",
            final_path.display()
        )),
        Err(meta_err) => Err(format!(
            "rollback verification of {} also failed (both links may remain): {meta_err}",
            final_path.display()
        )),
    }
}

fn record_stem(secs: u64, pid: u32, attempt: u64, safe_commit: &str) -> String {
    if attempt == 0 {
        format!("soak-{secs}-{pid}-{safe_commit}")
    } else {
        format!("soak-{secs}-{pid}-{attempt}-{safe_commit}")
    }
}
