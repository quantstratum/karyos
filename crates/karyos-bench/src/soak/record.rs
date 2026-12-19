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
            "{{\"type\":\"header\",\"host\":{},\"os\":{},\"arch\":{},\"cpu\":{},\"cores\":{},\"profile\":{},\"commit\":{},\"environment\":{},\"qualification\":{},\"build_info\":{},\"mode\":{},\"seed\":{},\"duration_secs\":{:.3},\"term_length\":{},\"target_rate\":{},\"idle_strategy\":{},\"warmup_secs\":{:.3},\"startup_timeout_secs\":{:.3},\"stall_secs\":{:.3},\"drain_timeout_secs\":{:.3},\"shutdown_timeout_secs\":{:.3},\"sample_interval_secs\":{:.3},\"rss_slack_bytes\":{},\"determinism\":{},\"unavailable_metrics\":{},\"covers\":{},\"does_not_cover\":{}}}",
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
#[derive(Debug, Clone)]
pub struct SummaryRecord<'a> {
    /// Final verdict.
    pub verdict: &'a Verdict,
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
            "{{\"type\":\"summary\",\"verdict\":{},\"verdict_detail\":{},\"achieved_duration_secs\":{:.3},\"accepted\":{},\"received\":{},\"bytes_accepted\":{},\"bytes_received\":{},\"fragmented_received\":{},\"publisher_digest\":{},\"subscriber_digest\":{},\"back_pressured\":{},\"admin_action\":{},\"not_connected\":{},\"stream_floor_delta\":{},\"term_rotations_estimate\":{},\"offered_rate\":{},\"achieved_rate_mean\":{:.3},\"interval_rate_min\":{},\"interval_rate_max\":{},\"rss_first_bytes\":{},\"rss_last_bytes\":{},\"rss_max_bytes\":{},\"rss_slope_bytes_per_sec\":{},\"alloc_count_build\":{},\"unavailable_metrics\":{},\"covers\":{},\"does_not_cover\":{}}}",
            json_string(&self.verdict.code()),
            json_string(self.verdict.detail()),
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

/// Streaming JSONL file writer for one soak run.
#[derive(Debug)]
pub struct RecordWriter {
    path: PathBuf,
    writer: BufWriter<File>,
}

impl RecordWriter {
    /// Creates `<dir>/soak-<unix_secs>-<pid>-<commit>.jsonl`.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or file cannot be created.
    pub fn create(dir: &Path, commit: &str) -> Result<Self, String> {
        std::fs::create_dir_all(dir)
            .map_err(|cause| format!("create record directory {}: {cause}", dir.display()))?;
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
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
            let file_name = if attempt == 0 {
                format!("soak-{secs}-{}-{safe_commit}.jsonl", std::process::id())
            } else {
                format!(
                    "soak-{secs}-{}-{attempt}-{safe_commit}.jsonl",
                    std::process::id()
                )
            };
            let path = dir.join(file_name);
            match OpenOptions::new().create_new(true).write(true).open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        writer: BufWriter::new(file),
                    });
                }
                Err(cause) if cause.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(cause) => {
                    return Err(format!("open record file {}: {cause}", path.display()));
                }
            }
        }
        Err(format!(
            "exhausted unique record file names in {}",
            dir.display()
        ))
    }

    /// Path of the JSONL file being written.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes one JSONL line and flushes it so interrupted runs retain evidence.
    ///
    /// # Errors
    ///
    /// Returns an error if writing or flushing fails.
    pub fn write_line(&mut self, line: &str) -> Result<(), String> {
        writeln!(self.writer, "{line}")
            .and_then(|()| self.writer.flush())
            .map_err(|cause| format!("write record file {}: {cause}", self.path.display()))
    }

    /// Writes the final summary JSONL line, flushes the buffer, and syncs file
    /// data to storage so the terminal verdict is durable.
    ///
    /// # Errors
    ///
    /// Returns an error if writing, flushing or syncing fails.
    pub fn write_summary_line(&mut self, line: &str) -> Result<(), String> {
        self.write_line(line)?;
        self.writer
            .get_ref()
            .sync_data()
            .map_err(|cause| format!("sync record file {}: {cause}", self.path.display()))
    }
}
