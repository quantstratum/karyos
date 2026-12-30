// SPDX-License-Identifier: Apache-2.0

//! Where a thread may run, what processor time it used, and pinning it. Linux
//! only: elsewhere nothing is known and pinning is refused.

use crate::workloads::BenchError;

/// The thread id of the caller.
fn thread() -> Option<String> {
    let link = std::fs::read_link("/proc/thread-self").ok()?;
    Some(link.file_name()?.to_str()?.to_string())
}

/// The processors that the calling thread may run on, as `0-3,8`.
pub(super) fn allowed() -> Option<String> {
    let status = std::fs::read_to_string("/proc/thread-self/status").ok()?;
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?;
    Some(list.trim().to_string())
}

/// The processor time of the calling thread so far, in ns. The kernel brings it up
/// to date at each scheduler tick, so it can be some ms behind.
pub(super) fn used() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    stat.split_whitespace().next()?.parse().ok()
}

/// Keeps the calling thread on processor `cpu`.
pub(super) fn pin(cpu: usize) -> Result<(), BenchError> {
    let refuse = |why: String| BenchError(format!("pin to processor {cpu}: {why}"));
    let thread = thread().ok_or_else(|| refuse("needs Linux".to_string()))?;
    let cpu = cpu.to_string();
    let _ = crate::env::run("taskset", &["-p", "-c", &cpu, &thread]).map_err(refuse)?;
    let now = allowed();
    if now.as_ref() != Some(&cpu) {
        return Err(refuse(format!("the thread may run on {now:?}")));
    }
    Ok(())
}
