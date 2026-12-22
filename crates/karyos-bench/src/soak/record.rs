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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

/// Streaming JSONL file writer for one soak run.
///
/// Writes into a new same-directory `*.jsonl.partial` file while the run is in
/// progress and publishes `*.jsonl` without overwrite via `hard_link`.
/// Publication with verified parent directory identity, file identity and
/// directory sync is supported only on Linux and macOS; unsupported targets
/// fail closed before creating any final link.
///
/// At [`Self::create`], on Linux and macOS the writer opens the output
/// directory and binds its identity by device, inode and directory file type
/// without canonicalizing or using path strings as identity.
///
/// Terminal publication runs in a fixed order: write and flush the summary line
/// to `*.jsonl.partial`, flush file contents via `sync_data`, open the output
/// directory explicitly, verify both the opened directory handle and directory
/// path still match the created directory identity by device, inode and
/// directory file type (never following a leaf symlink while allowing stable
/// ancestor symlinks such as `/var` on macOS), verify `*.jsonl.partial` still
/// matches the open staged file by device and inode (never file length and
/// never following symlinks), create the non-overwriting `*.jsonl` hard link,
/// recheck directory identity and verify the linked `*.jsonl` path matches the
/// open staged file by device and inode, flush the directory entry via
/// `sync_all` while keeping `*.jsonl.partial` intact, recheck directory and
/// linked file identity after `sync_all`, and finally verify directory and
/// `*.jsonl.partial` identity before and after best-effort removal.
///
/// # Durability, crash window, and limitations
///
/// - Caller precondition: the output directory and its ancestors must be a
///   stable, trusted, private directory controlled by the harness except for
///   cooperative filename collisions between sibling runs.
/// - Stably observable parent directory and file identity changes (such as
///   relocation, replacement or leaf symlink substitution before commit, around
///   hard-linking, during directory sync, during rollback or around cleanup)
///   are detected at the verification points. If identity cannot be established
///   at any required point, publication refuses success, preserves staging
///   including any unresolved partial or final link rather than unlinking from
///   an unverified replacement, and reports unresolved links together with any
///   primary and rollback failures.
/// - Full adversarial concurrent races and ABA swaps between checks cannot be
///   prevented by standard library path operations (`hard_link`, `remove_file`,
///   `symlink_metadata`). This writer does not promise immunity to concurrent
///   adversarial modification.
/// - Publication success is distinct from best-effort partial cleanup: if the
///   process crashes after `hard_link` and before `*.jsonl.partial` is unlinked
///   (before or after directory `sync_all`), or if removing `*.jsonl.partial`
///   fails or is skipped because the staged path changed while the directory
///   and published link remained valid, both `*.jsonl` and `*.jsonl.partial`
///   may remain on disk. When [`Self::commit_summary`] returns `Ok`, the
///   published `*.jsonl` file is complete while any leftover `*.jsonl.partial`
///   is an uncleaned staging name and any cleanup failure or skip is recorded
///   in [`Self::cleanup_diagnostic`].
/// - If a crash occurs after `hard_link` and before directory `sync_all`
///   completes, whether `*.jsonl` survives recovery depends on the filesystem.
///   On a non-crash error during directory `sync_all`, the writer rolls back
///   only a link in a verified parent directory matching the open staged file
///   by device and inode (never following symlinks and never deleting a
///   replacement or unrelated entry) and leaves `*.jsonl.partial` on disk as
///   incomplete diagnostic evidence.
/// - A published `*.jsonl` summary never overrides a nonzero run result and
///   never turns a failing, stalled, timed-out or invalid run into a pass.
/// - `sync_data` and `sync_all` only request OS-level flushes and do not
///   guarantee crash durability across volatile write caches, power loss,
///   filesystem bugs or storage faults. Parent directories created externally
///   or via `create_dir_all` during [`Self::create`] are not individually
///   synced.
#[derive(Debug)]
pub struct RecordWriter {
    dir: PathBuf,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    dir_identity: DirIdentity,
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
    /// file in `dir` without overwriting any existing file and binds the
    /// parent directory identity on Linux and macOS.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created or verified, or if
    /// the partial file cannot be created or verified.
    pub fn create(dir: &Path, commit: &str) -> Result<Self, String> {
        std::fs::create_dir_all(dir)
            .map_err(|cause| format!("create record directory {}: {cause}", dir.display()))?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let dir_identity = {
            let dir_file = File::open(dir)
                .map_err(|cause| format!("open record directory {}: {cause}", dir.display()))?;
            let Some(id) = dir_identity_from_file(&dir_file).map_err(|cause| {
                format!("verify opened record directory {}: {cause}", dir.display())
            })?
            else {
                return Err(format!("record path {} is not a directory", dir.display()));
            };
            verify_dir_path(id, dir, "during creation")?;
            id
        };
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
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    {
                        verify_dir_path(dir_identity, dir, "after staging creation")?;
                        match is_same_file(&file, &partial_path) {
                            Ok(true) => {}
                            Ok(false) => {
                                return Err(format!(
                                    "staged partial record path {} no longer refers to created file",
                                    partial_path.display()
                                ));
                            }
                            Err(cause) => {
                                return Err(format!(
                                    "verify staged partial record path {} after creation: {cause}",
                                    partial_path.display()
                                ));
                            }
                        }
                    }
                    return Ok(Self {
                        dir: dir.to_path_buf(),
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        dir_identity,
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
    /// `sync_data`, opens the output directory, verifies parent directory and
    /// staged file identity, publishes a non-overwriting `*.jsonl` hard link,
    /// rechecks parent directory and linked file identity, syncs the directory
    /// via `sync_all`, rechecks parent directory and linked file identity after
    /// sync, and then performs identity-checked best-effort cleanup of
    /// `*.jsonl.partial`.
    ///
    /// On any write, flush, file sync, unsupported platform, directory open,
    /// directory or file identity check, publication or directory sync error,
    /// the writer transitions to a terminal failed state so neither further
    /// writes nor a second commit attempt can succeed. Any newly linked
    /// `*.jsonl` name verified in the original directory to match this writer's
    /// staged file is rolled back while preserving `*.jsonl.partial` on disk as
    /// incomplete evidence. If parent directory or file identity cannot be
    /// established, staging and any unresolved link are preserved rather than
    /// unlinking from an unverified replacement.
    ///
    /// # Errors
    ///
    /// Returns an error if writing, flushing, syncing, platform validation,
    /// directory open/sync, directory or file identity verification or
    /// publication fails.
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
        dir_sync: D,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(&File) -> std::io::Result<()>,
        O: FnOnce(&Path) -> std::io::Result<File>,
        D: FnMut(&File) -> std::io::Result<()>,
    {
        self.commit_summary_steps(
            line,
            file_sync,
            open_dir,
            |staged, published| std::fs::hard_link(staged, published),
            dir_sync,
        )
    }

    /// Runs the publication steps in order. The link step is a parameter so
    /// tests can relocate the directory between the check that precedes the
    /// link and the check that follows it.
    fn commit_summary_steps<F, O, L, D>(
        &mut self,
        line: &str,
        file_sync: F,
        open_dir: O,
        mut link: L,
        mut dir_sync: D,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(&File) -> std::io::Result<()>,
        O: FnOnce(&Path) -> std::io::Result<File>,
        L: FnMut(&Path, &Path) -> std::io::Result<()>,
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
            let _ = (&open_dir, &mut link, &mut dir_sync);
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

            verify_dir_file(
                self.dir_identity,
                &dir_file,
                &self.dir,
                "before publication",
            )?;
            verify_dir_path(self.dir_identity, &self.dir, "before publication")?;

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
                match link(&self.partial_path, &final_path) {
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

            if let Err(detail) = verify_dir_path(self.dir_identity, &self.dir, "after link") {
                return Err(format!(
                    "{detail} after linking {}; rollback skipped (unresolved partial or final links may remain)",
                    final_path.display()
                ));
            }
            if let Err(detail) = verify_dir_file(
                self.dir_identity,
                &dir_file,
                &self.dir,
                "before directory sync",
            ) {
                return Err(format!(
                    "{detail} after linking {}; rollback skipped (unresolved partial or final links may remain)",
                    final_path.display()
                ));
            }

            match is_same_file(self.writer.get_ref(), &final_path) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "published record path {} does not refer to staged file after link; rollback skipped (unresolved partial or final links may remain)",
                        final_path.display()
                    ));
                }
                Err(cause) => {
                    return Err(format!(
                        "verify published record path {} after link: {cause}; rollback skipped (unresolved partial or final links may remain)",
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
                    self.dir_identity,
                    &self.dir,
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

            if let Err(detail) = verify_dir_file(
                self.dir_identity,
                &dir_file,
                &self.dir,
                "after directory sync",
            ) {
                return Err(format!(
                    "{detail} for {}; staging preserved (unresolved partial or final links may remain)",
                    final_path.display()
                ));
            }
            if let Err(detail) =
                verify_dir_path(self.dir_identity, &self.dir, "after directory sync")
            {
                return Err(format!(
                    "{detail} for {}; staging preserved (unresolved partial or final links may remain)",
                    final_path.display()
                ));
            }
            match is_same_file(self.writer.get_ref(), &final_path) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "published record path {} no longer refers to staged file after directory sync; staging preserved (unresolved partial or final links may remain)",
                        final_path.display()
                    ));
                }
                Err(cause) => {
                    return Err(format!(
                        "verify published record path {} after directory sync: {cause}; staging preserved (unresolved partial or final links may remain)",
                        final_path.display()
                    ));
                }
            }

            // Publication is complete and directory-synced. Identity-checked
            // best-effort cleanup of the staging name is intentionally separate
            // and happens last; directory identity is rechecked before and
            // after cleanup before reporting commit success.
            if let Err(detail) = verify_dir_path(
                self.dir_identity,
                &self.dir,
                "before staged partial cleanup",
            ) {
                return Err(format!(
                    "{detail}; staging preserved (unresolved partial or final links may remain)"
                ));
            }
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
            if let Err(detail) =
                verify_dir_path(self.dir_identity, &self.dir, "after staged partial cleanup")
            {
                return Err(format!(
                    "{detail} (unresolved partial or final links may remain)"
                ));
            }
            self.state = CommitState::Committed(final_path.clone());
            Ok(final_path)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn dir_identity_from_file(dir_file: &File) -> Result<Option<DirIdentity>, std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Ok(None);
    }
    Ok(Some(DirIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn dir_identity_from_path(path: &Path) -> Result<Option<DirIdentity>, std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;

    let normalized = path.components().as_path();
    let meta = std::fs::symlink_metadata(normalized)?;
    if !meta.file_type().is_dir() {
        return Ok(None);
    }
    Ok(Some(DirIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_dir_file(
    expected: DirIdentity,
    dir_file: &File,
    dir: &Path,
    stage: &str,
) -> Result<(), String> {
    match dir_identity_from_file(dir_file) {
        Ok(Some(actual)) if actual == expected => Ok(()),
        Ok(_) => Err(format!(
            "opened record directory {} no longer matches created directory {stage}",
            dir.display()
        )),
        Err(cause) => Err(format!(
            "verify opened record directory {} {stage}: {cause}",
            dir.display()
        )),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_dir_path(expected: DirIdentity, dir: &Path, stage: &str) -> Result<(), String> {
    match dir_identity_from_path(dir) {
        Ok(Some(actual)) if actual == expected => Ok(()),
        Ok(_) => Err(format!(
            "record directory {} no longer matches opened directory {stage}",
            dir.display()
        )),
        Err(cause) => Err(format!(
            "verify record directory {} {stage}: {cause}",
            dir.display()
        )),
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
    expected_dir: DirIdentity,
    dir: &Path,
    staged: &File,
    final_path: &Path,
    dir_file: &File,
    dir_sync: &mut D,
) -> Result<(), String>
where
    D: FnMut(&File) -> std::io::Result<()>,
{
    if let Err(detail) = verify_dir_file(expected_dir, dir_file, dir, "before rollback") {
        return Err(format!(
            "rollback skipped: {detail} (unresolved partial or final links may remain)"
        ));
    }
    if let Err(detail) = verify_dir_path(expected_dir, dir, "before rollback") {
        return Err(format!(
            "rollback skipped: {detail} (unresolved partial or final links may remain)"
        ));
    }
    match is_same_file(staged, final_path) {
        Ok(true) => {
            if let Err(rm_err) = std::fs::remove_file(final_path) {
                return Err(format!(
                    "rollback unlink {} also failed (both links may remain): {rm_err}",
                    final_path.display()
                ));
            }
            if let Err(detail) = verify_dir_file(
                expected_dir,
                dir_file,
                dir,
                "before rollback directory sync",
            ) {
                return Err(format!(
                    "rollback directory sync skipped: {detail} (unresolved partial or final links may remain)"
                ));
            }
            if let Err(detail) =
                verify_dir_path(expected_dir, dir, "before rollback directory sync")
            {
                return Err(format!(
                    "rollback directory sync skipped: {detail} (unresolved partial or final links may remain)"
                ));
            }
            if let Err(rb_sync_err) = dir_sync(dir_file) {
                return Err(format!(
                    "rollback directory sync also failed: {rb_sync_err}"
                ));
            }
            if let Err(detail) = verify_dir_path(expected_dir, dir, "after rollback directory sync")
            {
                return Err(format!(
                    "rollback verification failed: {detail} (unresolved partial or final links may remain)"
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]
mod tests {
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct PrivateSandbox(PathBuf);

    impl PrivateSandbox {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            for _ in 0..1000 {
                let id = SANDBOX_COUNTER.fetch_add(1, Ordering::Relaxed);
                let path =
                    std::env::temp_dir().join(format!("karyos-record-reloc-{label}-{pid}-{id}"));
                match DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(cause) if cause.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(cause) => {
                        panic!("create private sandbox {}: {cause}", path.display());
                    }
                }
            }
            panic!("exhausted private sandbox names for {label}");
        }

        fn create_private_subdir(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create private subdir");
            path
        }

        fn child(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for PrivateSandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn path_dev_ino(path: &Path) -> (u64, u64) {
        let meta = std::fs::symlink_metadata(path).expect("symlink_metadata");
        (meta.dev(), meta.ino())
    }

    fn file_dev_ino(file: &File) -> (u64, u64) {
        let meta = file.metadata().expect("file metadata");
        (meta.dev(), meta.ino())
    }

    fn sorted_dir_entries(dir: &Path) -> Vec<PathBuf> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| entry.expect("dir entry").path())
            .collect();
        entries.sort();
        entries
    }

    fn has_final_jsonl_entry(entries: &[PathBuf]) -> bool {
        entries
            .iter()
            .any(|path| path.to_string_lossy().ends_with(".jsonl"))
    }

    #[test]
    fn directory_relocation_with_moved_staging_inode_is_rejected_without_publishing() {
        let sandbox = PrivateSandbox::new("reloc-moved-inode");
        let record_dir = sandbox.create_private_subdir("records");
        let relocated_dir = sandbox.child("records-relocated");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let partial_name = partial_path
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let staged_id = path_dev_ino(&partial_path);
        let orig_dir_id = path_dev_ino(&record_dir);

        let mut dir_sync_calls = 0u32;
        let result = writer.commit_summary_inner(
            "{\"type\":\"summary\",\"verdict\":\"pass\"}",
            File::sync_data,
            |dir| {
                // Open the original private directory, relocate it to a fresh
                // sibling, create a private replacement directory at the old
                // path, move the original staging inode into the replacement
                // under the same basename, and return the original handle.
                let orig_dir_handle = File::open(dir)?;
                assert_eq!(file_dev_ino(&orig_dir_handle), orig_dir_id);

                std::fs::rename(dir, &relocated_dir)?;
                DirBuilder::new().mode(0o700).create(dir)?;
                std::fs::rename(relocated_dir.join(&partial_name), dir.join(&partial_name))?;

                assert_ne!(
                    path_dev_ino(dir),
                    orig_dir_id,
                    "replacement directory must be a distinct inode"
                );
                assert_eq!(
                    path_dev_ino(&partial_path),
                    staged_id,
                    "moved staging file must preserve the original inode"
                );
                Ok(orig_dir_handle)
            },
            |dir_file| {
                dir_sync_calls += 1;
                dir_file.sync_all()
            },
        );

        let err = result.expect_err(
            "directory relocation between open_dir and hard_link must be rejected even when staging inode matches",
        );
        assert!(
            writer.committed_path().is_none(),
            "rejected relocation must not report a committed path: {err}"
        );

        // The original staging inode must be retained intact.
        let retained_meta =
            std::fs::symlink_metadata(&partial_path).expect("staging inode must be retained");
        assert!(
            retained_meta.file_type().is_file(),
            "retained staging entry must remain a regular file"
        );
        assert_eq!(
            (retained_meta.dev(), retained_meta.ino()),
            staged_id,
            "retained staging entry must be the original staging inode"
        );

        // Neither the replacement directory nor the relocated original
        // directory may contain any published .jsonl entry.
        let replacement_entries = sorted_dir_entries(&record_dir);
        let relocated_entries = sorted_dir_entries(&relocated_dir);
        assert!(
            !has_final_jsonl_entry(&replacement_entries),
            "replacement directory must contain no .jsonl entry: {replacement_entries:?}"
        );
        assert!(
            !has_final_jsonl_entry(&relocated_entries),
            "relocated directory must contain no .jsonl entry: {relocated_entries:?}"
        );
        assert_eq!(replacement_entries, vec![partial_path]);
        assert!(
            relocated_entries.is_empty(),
            "relocated original directory must remain empty: {relocated_entries:?}"
        );
        assert_eq!(
            dir_sync_calls, 0,
            "wrong directory handle must not be synced for a rejected relocation"
        );

        // Failed commit must remain latched against further writes or retries.
        assert!(writer.write_line("{\"extra\":true}").is_err());
        assert!(
            writer
                .commit_summary("{\"type\":\"summary\",\"verdict\":\"pass\"}")
                .is_err()
        );
    }

    #[test]
    fn directory_relocation_around_the_link_is_refused_before_directory_sync() {
        // Relocating before the link puts the published name in the
        // replacement; relocating after it leaves the name in the original.
        // Neither may be synced or reported as committed.
        for relocate_before_link in [true, false] {
            let sandbox = PrivateSandbox::new("reloc-around-link");
            let record_dir = sandbox.create_private_subdir("records");
            let relocated_dir = sandbox.child("records-relocated");

            let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
            writer.write_line("{\"type\":\"header\"}").unwrap();
            let partial_path = writer.partial_path().to_path_buf();
            let partial_name = partial_path
                .file_name()
                .expect("partial filename")
                .to_os_string();
            let staged_id = path_dev_ino(&partial_path);

            let relocate = || -> std::io::Result<()> {
                std::fs::rename(&record_dir, &relocated_dir)?;
                DirBuilder::new().mode(0o700).create(&record_dir)?;
                std::fs::rename(
                    relocated_dir.join(&partial_name),
                    record_dir.join(&partial_name),
                )
            };
            let mut dir_sync_calls = 0u32;
            let err = writer
                .commit_summary_steps(
                    "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                    File::sync_data,
                    |dir| File::open(dir),
                    |staged, published| {
                        if relocate_before_link {
                            relocate()?;
                            std::fs::hard_link(staged, published)
                        } else {
                            std::fs::hard_link(staged, published)?;
                            relocate()
                        }
                    },
                    |dir_file| {
                        dir_sync_calls += 1;
                        dir_file.sync_all()
                    },
                )
                .expect_err("relocation around the link must fail closed");

            assert!(err.contains("after link"), "{err}");
            assert!(err.contains("rollback skipped"), "{err}");
            assert_eq!(dir_sync_calls, 0, "{err}");
            assert!(writer.committed_path().is_none());
            assert_eq!(path_dev_ino(&partial_path), staged_id);
            let holder = if relocate_before_link {
                &record_dir
            } else {
                &relocated_dir
            };
            assert!(has_final_jsonl_entry(&sorted_dir_entries(holder)));
            assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());
        }
    }

    #[test]
    fn stable_parent_directory_publishes_and_syncs_same_directory_inode() {
        let sandbox = PrivateSandbox::new("stable-parent");
        let record_dir = sandbox.create_private_subdir("records");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let staged_id = path_dev_ino(&partial_path);
        let orig_dir_id = path_dev_ino(&record_dir);

        let mut synced_dir_ids = Vec::new();
        let final_path = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| {
                    let handle = File::open(dir)?;
                    assert_eq!(file_dev_ino(&handle), orig_dir_id);
                    Ok(handle)
                },
                |dir_file| {
                    synced_dir_ids.push(file_dev_ino(dir_file));
                    dir_file.sync_all()
                },
            )
            .expect("stable parent directory must publish cleanly");

        assert_eq!(synced_dir_ids, vec![orig_dir_id]);
        assert_eq!(path_dev_ino(&record_dir), orig_dir_id);
        assert_eq!(writer.committed_path(), Some(final_path.as_path()));
        assert!(writer.cleanup_diagnostic().is_none());
        assert_eq!(path_dev_ino(&final_path), staged_id);
        assert!(!partial_path.exists());
        assert_eq!(sorted_dir_entries(&record_dir), vec![final_path.clone()]);

        let contents = std::fs::read_to_string(&final_path).unwrap();
        assert!(contents.contains("\"type\":\"header\""), "{contents}");
        assert!(contents.contains("\"verdict\":\"pass\""), "{contents}");
    }

    #[test]
    fn directory_relocation_without_staging_alias_is_rejected_and_preserves_staging_inode() {
        // Case 1: original directory renamed to sibling and replaced by an
        // empty private directory, leaving no alias of the staging inode at
        // the old path.
        let sandbox_empty = PrivateSandbox::new("reloc-empty-replacement");
        let record_dir = sandbox_empty.create_private_subdir("records");
        let relocated_dir = sandbox_empty.child("records-relocated");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let partial_name = partial_path
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let staged_id = path_dev_ino(&partial_path);

        let mut dir_sync_called = false;
        let err = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| {
                    let orig_dir_handle = File::open(dir)?;
                    std::fs::rename(dir, &relocated_dir)?;
                    DirBuilder::new().mode(0o700).create(dir)?;
                    Ok(orig_dir_handle)
                },
                |dir_file| {
                    dir_sync_called = true;
                    dir_file.sync_all()
                },
            )
            .expect_err("relocation with empty replacement directory must be rejected");
        assert!(writer.committed_path().is_none(), "{err}");
        assert!(!dir_sync_called);

        let relocated_partial = relocated_dir.join(&partial_name);
        assert_eq!(path_dev_ino(&relocated_partial), staged_id);
        assert!(sorted_dir_entries(&record_dir).is_empty());
        let relocated_entries = sorted_dir_entries(&relocated_dir);
        assert!(!has_final_jsonl_entry(&relocated_entries));
        assert_eq!(relocated_entries, vec![relocated_partial]);

        // Case 2: original directory renamed to sibling with no replacement
        // directory at the old path.
        let sandbox_gone = PrivateSandbox::new("reloc-no-replacement");
        let record_dir_gone = sandbox_gone.create_private_subdir("records");
        let relocated_dir_gone = sandbox_gone.child("records-relocated");

        let mut writer_gone = RecordWriter::create(&record_dir_gone, "abc1234").unwrap();
        writer_gone.write_line("{\"type\":\"header\"}").unwrap();

        let partial_gone = writer_gone.partial_path().to_path_buf();
        let partial_name_gone = partial_gone
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let staged_id_gone = path_dev_ino(&partial_gone);

        let mut dir_sync_called_gone = false;
        let err_gone = writer_gone
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| {
                    let orig_dir_handle = File::open(dir)?;
                    std::fs::rename(dir, &relocated_dir_gone)?;
                    Ok(orig_dir_handle)
                },
                |dir_file| {
                    dir_sync_called_gone = true;
                    dir_file.sync_all()
                },
            )
            .expect_err("relocation without replacement directory must be rejected");
        assert!(writer_gone.committed_path().is_none(), "{err_gone}");
        assert!(!dir_sync_called_gone);
        assert!(!record_dir_gone.exists());

        let relocated_partial_gone = relocated_dir_gone.join(&partial_name_gone);
        assert_eq!(path_dev_ino(&relocated_partial_gone), staged_id_gone);
        let relocated_entries_gone = sorted_dir_entries(&relocated_dir_gone);
        assert!(!has_final_jsonl_entry(&relocated_entries_gone));
        assert_eq!(relocated_entries_gone, vec![relocated_partial_gone]);
    }

    #[test]
    fn directory_replacement_before_commit_is_rejected_even_when_staging_inode_moves() {
        use std::os::unix::fs::symlink;

        // Case 1: parent directory is swapped before commit_summary is called,
        // with the original staging inode moved into the replacement directory.
        let sandbox = PrivateSandbox::new("reloc-before-commit");
        let record_dir = sandbox.create_private_subdir("records");
        let relocated_dir = sandbox.child("records-relocated");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let partial_name = partial_path
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let staged_id = path_dev_ino(&partial_path);

        std::fs::rename(&record_dir, &relocated_dir).unwrap();
        DirBuilder::new().mode(0o700).create(&record_dir).unwrap();
        std::fs::rename(
            relocated_dir.join(&partial_name),
            record_dir.join(&partial_name),
        )
        .unwrap();

        let mut dir_sync_calls = 0u32;
        let err = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |dir_file| {
                    dir_sync_calls += 1;
                    dir_file.sync_all()
                },
            )
            .expect_err("directory swap before commit must fail closed");
        assert!(err.contains("no longer matches created directory"), "{err}");
        assert!(writer.committed_path().is_none());
        assert_eq!(dir_sync_calls, 0);
        assert_eq!(path_dev_ino(&partial_path), staged_id);
        assert_eq!(sorted_dir_entries(&record_dir), vec![partial_path]);
        assert!(sorted_dir_entries(&relocated_dir).is_empty());
        assert!(writer.write_line("{\"extra\":true}").is_err());
        assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());

        // Case 2: parent directory is replaced by a symlink pointing back to
        // the relocated original directory before commit. File::open follows
        // the symlink to the original inode, so symlink_metadata must still
        // reject the leaf symlink.
        let sandbox_sym = PrivateSandbox::new("reloc-before-commit-symlink");
        let record_dir_sym = sandbox_sym.create_private_subdir("records");
        let relocated_dir_sym = sandbox_sym.child("records-relocated");

        let mut writer_sym = RecordWriter::create(&record_dir_sym, "abc1234").unwrap();
        writer_sym.write_line("{\"type\":\"header\"}").unwrap();
        let partial_name_sym = writer_sym
            .partial_path()
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let staged_id_sym = path_dev_ino(writer_sym.partial_path());

        std::fs::rename(&record_dir_sym, &relocated_dir_sym).unwrap();
        symlink(&relocated_dir_sym, &record_dir_sym).unwrap();

        let mut sym_sync_calls = 0u32;
        let err_sym = writer_sym
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |dir_file| {
                    sym_sync_calls += 1;
                    dir_file.sync_all()
                },
            )
            .expect_err("leaf symlink replacement before commit must fail closed");
        assert!(
            err_sym.contains("no longer matches opened directory"),
            "{err_sym}"
        );
        assert!(writer_sym.committed_path().is_none());
        assert_eq!(sym_sync_calls, 0);
        assert!(
            std::fs::symlink_metadata(&record_dir_sym)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let relocated_partial = relocated_dir_sym.join(&partial_name_sym);
        assert_eq!(path_dev_ino(&relocated_partial), staged_id_sym);
        assert_eq!(
            sorted_dir_entries(&relocated_dir_sym),
            vec![relocated_partial]
        );
    }

    #[test]
    fn directory_replacement_during_dir_sync_success_refuses_commit_and_preserves_entries() {
        let sandbox = PrivateSandbox::new("reloc-during-sync-ok");
        let record_dir = sandbox.create_private_subdir("records");
        let relocated_dir = sandbox.child("records-relocated");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let partial_name = partial_path
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let expected_final_name = partial_name
            .to_string_lossy()
            .strip_suffix(".partial")
            .expect("partial suffix")
            .to_string();
        let staged_id = path_dev_ino(&partial_path);

        let err = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |dir_file| {
                    dir_file.sync_all()?;
                    std::fs::rename(&record_dir, &relocated_dir)?;
                    DirBuilder::new().mode(0o700).create(&record_dir)?;
                    // Plant unrelated files at both the partial and final names
                    // in the replacement directory; neither may be deleted.
                    std::fs::write(record_dir.join(&partial_name), "unrelated-partial\n")?;
                    std::fs::write(record_dir.join(&expected_final_name), "unrelated-final\n")?;
                    Ok(())
                },
            )
            .expect_err("directory swap during successful dir_sync must fail closed");

        assert!(err.contains("after directory sync"), "{err}");
        assert!(err.contains("unresolved partial or final links"), "{err}");
        assert!(writer.committed_path().is_none());

        // Replacement directory's unrelated entries must remain untouched.
        assert_eq!(
            std::fs::read_to_string(record_dir.join(&partial_name)).unwrap(),
            "unrelated-partial\n"
        );
        assert_eq!(
            std::fs::read_to_string(record_dir.join(&expected_final_name)).unwrap(),
            "unrelated-final\n"
        );

        // Original staging and linked entry in the relocated directory remain intact.
        assert_eq!(path_dev_ino(&relocated_dir.join(&partial_name)), staged_id);
        assert_eq!(
            path_dev_ino(&relocated_dir.join(&expected_final_name)),
            staged_id
        );
        assert!(writer.write_line("{\"extra\":true}").is_err());
        assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());
    }

    #[test]
    fn directory_replacement_during_dir_sync_failure_skips_rollback_and_reports_both_errors() {
        // Case 1: directory swapped during failing dir_sync with an unrelated
        // entry at final_path in the replacement directory.
        let sandbox = PrivateSandbox::new("reloc-during-sync-fail");
        let record_dir = sandbox.create_private_subdir("records");
        let relocated_dir = sandbox.child("records-relocated");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();

        let partial_path = writer.partial_path().to_path_buf();
        let partial_name = partial_path
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let expected_final_name = partial_name
            .to_string_lossy()
            .strip_suffix(".partial")
            .expect("partial suffix")
            .to_string();
        let staged_id = path_dev_ino(&partial_path);

        let mut dir_sync_calls = 0u32;
        let err = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |_dir_file| {
                    dir_sync_calls += 1;
                    std::fs::rename(&record_dir, &relocated_dir)?;
                    DirBuilder::new().mode(0o700).create(&record_dir)?;
                    std::fs::write(record_dir.join(&expected_final_name), "unrelated-final\n")?;
                    Err(std::io::Error::other("primary dir sync failure"))
                },
            )
            .expect_err("dir_sync failure after directory swap must fail");

        assert!(err.contains("primary dir sync failure"), "{err}");
        assert!(err.contains("rollback skipped"), "{err}");
        assert!(err.contains("unresolved partial or final links"), "{err}");
        assert_eq!(
            dir_sync_calls, 1,
            "rollback must not invoke dir_sync on unverified replacement"
        );
        assert!(writer.committed_path().is_none());
        assert_eq!(
            std::fs::read_to_string(record_dir.join(&expected_final_name)).unwrap(),
            "unrelated-final\n"
        );
        assert_eq!(path_dev_ino(&relocated_dir.join(&partial_name)), staged_id);
        assert_eq!(
            path_dev_ino(&relocated_dir.join(&expected_final_name)),
            staged_id
        );

        // Case 2: directory swapped during failing dir_sync AND the linked
        // staging inode is moved into the replacement directory at final_path.
        // Rollback must still refuse to unlink from the unverified replacement.
        let sandbox_moved = PrivateSandbox::new("reloc-during-sync-fail-moved");
        let record_dir_m = sandbox_moved.create_private_subdir("records");
        let relocated_dir_m = sandbox_moved.child("records-relocated");

        let mut writer_m = RecordWriter::create(&record_dir_m, "abc1234").unwrap();
        writer_m.write_line("{\"type\":\"header\"}").unwrap();
        let partial_name_m = writer_m
            .partial_path()
            .file_name()
            .expect("partial filename")
            .to_os_string();
        let final_name_m = partial_name_m
            .to_string_lossy()
            .strip_suffix(".partial")
            .expect("partial suffix")
            .to_string();
        let staged_id_m = path_dev_ino(writer_m.partial_path());

        let mut sync_calls_m = 0u32;
        let err_m = writer_m
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |_dir_file| {
                    sync_calls_m += 1;
                    std::fs::rename(&record_dir_m, &relocated_dir_m)?;
                    DirBuilder::new().mode(0o700).create(&record_dir_m)?;
                    std::fs::rename(
                        relocated_dir_m.join(&final_name_m),
                        record_dir_m.join(&final_name_m),
                    )?;
                    Err(std::io::Error::other("primary dir sync failure moved"))
                },
            )
            .expect_err("dir_sync failure with moved link in replacement must fail");

        assert!(err_m.contains("primary dir sync failure moved"), "{err_m}");
        assert!(err_m.contains("rollback skipped"), "{err_m}");
        assert!(
            err_m.contains("unresolved partial or final links"),
            "{err_m}"
        );
        assert_eq!(sync_calls_m, 1);
        assert!(writer_m.committed_path().is_none());
        assert_eq!(
            path_dev_ino(&record_dir_m.join(&final_name_m)),
            staged_id_m,
            "rollback must not unlink from an unverified replacement directory"
        );
        assert_eq!(
            path_dev_ino(&relocated_dir_m.join(&partial_name_m)),
            staged_id_m
        );
    }

    #[test]
    fn linked_file_substitution_during_successful_dir_sync_refuses_commit_and_preserves_staging() {
        use std::os::unix::fs::symlink;

        // Case 1: final .jsonl replaced by a same-length regular file during
        // successful dir_sync.
        let sandbox = PrivateSandbox::new("subst-final-regular");
        let record_dir = sandbox.create_private_subdir("records");

        let mut writer = RecordWriter::create(&record_dir, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();
        let partial_path = writer.partial_path().to_path_buf();
        let expected_final = PathBuf::from(
            partial_path
                .to_string_lossy()
                .strip_suffix(".partial")
                .expect("partial suffix"),
        );
        let staged_id = path_dev_ino(&partial_path);
        let mut replacement_bytes = Vec::new();

        let err = writer
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |dir_file| {
                    dir_file.sync_all()?;
                    let staged_len = usize::try_from(std::fs::metadata(&partial_path)?.len())
                        .expect("small staged file length");
                    replacement_bytes = vec![b'S'; staged_len];
                    std::fs::remove_file(&expected_final)?;
                    std::fs::write(&expected_final, &replacement_bytes)?;
                    Ok(())
                },
            )
            .expect_err("linked file substitution during dir_sync must fail closed");

        assert!(
            err.contains("no longer refers to staged file after directory sync"),
            "{err}"
        );
        assert!(err.contains("unresolved partial or final links"), "{err}");
        assert!(writer.committed_path().is_none());
        assert_eq!(path_dev_ino(&partial_path), staged_id);
        assert_eq!(std::fs::read(&expected_final).unwrap(), replacement_bytes);
        assert!(writer.write_line("{\"extra\":true}").is_err());
        assert!(writer.commit_summary("{\"type\":\"summary\"}").is_err());

        // Case 2: final .jsonl replaced by a symlink pointing to the staged
        // partial file itself during successful dir_sync.
        let sandbox_sym = PrivateSandbox::new("subst-final-symlink");
        let record_dir_sym = sandbox_sym.create_private_subdir("records");

        let mut writer_sym = RecordWriter::create(&record_dir_sym, "abc1234").unwrap();
        writer_sym.write_line("{\"type\":\"header\"}").unwrap();
        let partial_sym = writer_sym.partial_path().to_path_buf();
        let final_sym = PathBuf::from(
            partial_sym
                .to_string_lossy()
                .strip_suffix(".partial")
                .expect("partial suffix"),
        );
        let staged_id_sym = path_dev_ino(&partial_sym);

        let err_sym = writer_sym
            .commit_summary_inner(
                "{\"type\":\"summary\",\"verdict\":\"pass\"}",
                File::sync_data,
                |dir| File::open(dir),
                |dir_file| {
                    dir_file.sync_all()?;
                    std::fs::remove_file(&final_sym)?;
                    symlink(&partial_sym, &final_sym)?;
                    Ok(())
                },
            )
            .expect_err("linked symlink substitution during dir_sync must fail closed");

        assert!(
            err_sym.contains("no longer refers to staged file after directory sync"),
            "{err_sym}"
        );
        assert!(writer_sym.committed_path().is_none());
        assert_eq!(path_dev_ino(&partial_sym), staged_id_sym);
        assert!(
            std::fs::symlink_metadata(&final_sym)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn stable_parent_with_ancestor_symlink_and_trailing_slash_publishes_cleanly() {
        use std::os::unix::fs::symlink;

        let sandbox = PrivateSandbox::new("stable-ancestor-symlink");
        let real_ancestor = sandbox.create_private_subdir("real-ancestor");
        let real_records = real_ancestor.join("records");
        DirBuilder::new().mode(0o700).create(&real_records).unwrap();
        let link_ancestor = sandbox.child("link-ancestor");
        symlink(&real_ancestor, &link_ancestor).unwrap();

        // Access the real records directory through a stable ancestor symlink
        // with a trailing slash (similar to macOS `/var/folders/.../T/`).
        let via_ancestor_symlink =
            PathBuf::from(format!("{}/", link_ancestor.join("records").display()));
        let real_dir_id = path_dev_ino(&real_records);

        let mut writer = RecordWriter::create(&via_ancestor_symlink, "abc1234").unwrap();
        writer.write_line("{\"type\":\"header\"}").unwrap();
        let partial_path = writer.partial_path().to_path_buf();
        let staged_id = path_dev_ino(&partial_path);

        let final_path = writer
            .commit_summary("{\"type\":\"summary\",\"verdict\":\"pass\"}")
            .expect("stable directory beneath an ancestor symlink must publish cleanly");

        assert_eq!(writer.committed_path(), Some(final_path.as_path()));
        assert!(writer.cleanup_diagnostic().is_none());
        assert_eq!(path_dev_ino(&final_path), staged_id);
        assert_eq!(path_dev_ino(&real_records), real_dir_id);
        assert!(!partial_path.exists());

        // Passing a leaf symlink directly as the record directory is rejected.
        let leaf_symlink = sandbox.child("records-leaf-link");
        symlink(&real_records, &leaf_symlink).unwrap();
        let err = RecordWriter::create(&leaf_symlink, "abc1234")
            .expect_err("leaf symlink as record directory must be rejected");
        assert!(err.contains("no longer matches opened directory"), "{err}");
    }
}
