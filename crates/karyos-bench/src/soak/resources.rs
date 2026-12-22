// SPDX-License-Identifier: Apache-2.0

//! Process resource sampling for functional soak runs using only `std`
//! (karyos#1470).

#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::env;

/// Resource reading for one process at one sample instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResources {
    /// Process identifier.
    pub pid: u32,
    /// Resident set size in bytes when available.
    pub rss_bytes: Option<u64>,
    /// High-water mark resident set size in bytes when available.
    pub hwm_bytes: Option<u64>,
    /// Anonymous resident memory in bytes when available.
    pub rss_anon_bytes: Option<u64>,
    /// Shared resident memory in bytes when available.
    pub rss_shmem_bytes: Option<u64>,
    /// Open file descriptor count when available.
    pub fd_count: Option<u64>,
    /// Thread count when available.
    pub threads: Option<u64>,
}

/// Which resource metrics are expected to be available and gated on a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredResourceMetrics {
    /// Resident set size must be readable.
    pub rss_bytes: bool,
    /// Open file descriptor count must be readable.
    pub fd_count: bool,
    /// Thread count must be readable.
    pub threads: bool,
}

impl RequiredResourceMetrics {
    /// Expected available metrics for the current target operating system.
    #[must_use]
    pub const fn for_current_platform() -> Self {
        if cfg!(target_os = "linux") {
            Self {
                rss_bytes: true,
                fd_count: true,
                threads: true,
            }
        } else if cfg!(target_os = "macos") {
            Self {
                rss_bytes: true,
                fd_count: true,
                threads: false,
            }
        } else {
            Self {
                rss_bytes: false,
                fd_count: false,
                threads: false,
            }
        }
    }
}

/// Names of resource metrics that are unavailable on the current platform.
#[must_use]
pub fn unavailable_platform_metrics() -> Vec<&'static str> {
    if cfg!(target_os = "linux") {
        Vec::new()
    } else if cfg!(target_os = "macos") {
        vec!["hwm_bytes", "rss_anon_bytes", "rss_shmem_bytes", "threads"]
    } else {
        vec![
            "rss_bytes",
            "hwm_bytes",
            "rss_anon_bytes",
            "rss_shmem_bytes",
            "fd_count",
            "threads",
        ]
    }
}

/// Samples resources for `pid` on the current platform.
#[must_use]
pub fn sample_process(pid: u32) -> ProcessResources {
    #[cfg(target_os = "linux")]
    {
        sample_linux(pid)
    }
    #[cfg(target_os = "macos")]
    {
        sample_macos(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessResources {
            pid,
            rss_bytes: None,
            hwm_bytes: None,
            rss_anon_bytes: None,
            rss_shmem_bytes: None,
            fd_count: None,
            threads: None,
        }
    }
}

/// Parses Linux `/proc/<pid>/status` fields into a [`ProcessResources`] record.
#[must_use]
pub fn parse_proc_status(pid: u32, text: &str, fd_count: Option<u64>) -> ProcessResources {
    let mut rss_bytes = None;
    let mut hwm_bytes = None;
    let mut rss_anon_bytes = None;
    let mut rss_shmem_bytes = None;
    let mut threads = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_bytes = parse_kib_to_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm_bytes = parse_kib_to_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("RssAnon:") {
            rss_anon_bytes = parse_kib_to_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("RssShmem:") {
            rss_shmem_bytes = parse_kib_to_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok());
        }
    }

    ProcessResources {
        pid,
        rss_bytes,
        hwm_bytes,
        rss_anon_bytes,
        rss_shmem_bytes,
        fd_count,
        threads,
    }
}

/// Parses a KiB value such as `" 12345 kB"` into bytes.
#[must_use]
pub fn parse_kib_to_bytes(text: &str) -> Option<u64> {
    let kib = text
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())?;
    kib.checked_mul(1024)
}

#[cfg(target_os = "linux")]
fn sample_linux(pid: u32) -> ProcessResources {
    let fd_count = count_dir_entries(&format!("/proc/{pid}/fd"), pid == std::process::id());
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    parse_proc_status(pid, &status, fd_count)
}

#[cfg(target_os = "macos")]
fn sample_macos(pid: u32) -> ProcessResources {
    // Count open descriptors before spawning `ps` so the child pipes are excluded.
    let fd_count = if pid == std::process::id() {
        count_dir_entries("/dev/fd", true)
    } else {
        None
    };
    let pid_text = pid.to_string();
    let rss_bytes = env::run_bounded(
        "ps",
        &["-o", "rss=", "-p", &pid_text],
        Duration::from_secs(2),
        4096,
    )
    .ok()
    .and_then(|out| parse_kib_to_bytes(&out));

    ProcessResources {
        pid,
        rss_bytes,
        hwm_bytes: None,
        rss_anon_bytes: None,
        rss_shmem_bytes: None,
        fd_count,
        threads: None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn count_dir_entries(path: &str, subtract_self: bool) -> Option<u64> {
    let entries = std::fs::read_dir(path).ok()?;
    let mut count = 0u64;
    for entry in entries {
        if entry.is_ok() {
            count = count.saturating_add(1);
        }
    }
    if subtract_self {
        Some(count.saturating_sub(1))
    } else {
        Some(count)
    }
}

/// Computes the median of a non-empty slice of `u64` values.
#[must_use]
pub fn median_u64(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted.get(mid).copied()
    } else {
        let low = sorted.get(mid.checked_sub(1)?)?;
        let high = sorted.get(mid)?;
        let sum = u128::from(*low) + u128::from(*high);
        u64::try_from(sum / 2).ok()
    }
}

/// Computes the ordinary least-squares slope in bytes per second for
/// `(elapsed_secs, rss_bytes)` pairs.
#[must_use]
pub fn rss_slope_bytes_per_sec(points: &[(f64, u64)]) -> Option<f64> {
    if points.len() < 2 {
        return None;
    }
    let n = points.len() as f64;
    let sum_x: f64 = points.iter().map(|(x, _)| *x).sum();
    let sum_y: f64 = points.iter().map(|(_, y)| *y as f64).sum();
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;

    let mut num = 0.0_f64;
    let mut den = 0.0_f64;
    for &(x, y) in points {
        let dx = x - mean_x;
        let dy = (y as f64) - mean_y;
        num += dx * dy;
        den += dx * dx;
    }
    if den <= f64::EPSILON {
        return None;
    }
    Some(num / den)
}
