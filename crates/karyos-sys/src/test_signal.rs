// SPDX-License-Identifier: Apache-2.0

//! Signals to a test's own child processes (feature `test-hooks`;
//! karyos#1425), for the tests of the crates that start `karyosd`,
//! `karyos-agent` or a driver in another process.
//!
//! The rule for every test of the workspace (`CONTRIBUTING.md`, "Tests
//! that start processes"): a test signals only a child it holds and has
//! not reaped, whose pid cannot belong to another process while it is
//! unreaped, and a process group only when that same unreaped child leads
//! it; never a pid read from a file, found by a pattern or by a port.
//! [`signal`] keeps the first half of the rule for any caller: it reads
//! the child's exit first, as `Child::try_wait` does, and sends nothing to
//! a child that has exited. A child that exits after that read stays
//! unreaped until its parent waits, so its pid is still its own when the
//! signal arrives.
//!
//! The signal goes through the system `kill` tool, so the tests need no
//! libc on any Unix host.

use std::io;
use std::process::{Child, Command, ExitStatus, Stdio};

/// Sends the signal `name` (as `kill` spells it: `TERM`, `STOP`, `CONT`)
/// to `child`, unless `child` has already exited. `Ok(None)` when the
/// signal was sent; `Ok(Some(status))` when `child` had exited, with its
/// status, and nothing was sent: as with `Child::try_wait`, the exit is
/// then reaped, and a later `wait` returns the same status.
///
/// # Errors
///
/// The error of reading the child's exit, of running `kill`, or a `kill`
/// that did not succeed.
pub fn signal(child: &mut Child, name: &str) -> io::Result<Option<ExitStatus>> {
    signal_with(child, |pid| send(pid, name))
}

/// [`signal`], with `send` in place of running `kill` on the child's pid.
fn signal_with(
    child: &mut Child,
    send: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<Option<ExitStatus>> {
    if let Some(status) = child.try_wait()? {
        return Ok(Some(status));
    }
    send(child.id())?;
    Ok(None)
}

/// Runs `kill -<name> <pid>`.
fn send(pid: u32, name: &str) -> io::Result<()> {
    let status = Command::new("kill")
        .arg(format!("-{name}"))
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("kill -{name} {pid}: {status}")))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use std::time::{Duration, Instant};

    use super::*;

    /// karyos#1425: a child already reaped is not signalled, and the
    /// status it exited with comes back; a child still running is.
    #[test]
    #[cfg_attr(miri, ignore = "spawns a process, which Miri cannot run")]
    fn a_reaped_child_is_not_signalled() {
        let mut child = Command::new("true").stdin(Stdio::null()).spawn().unwrap();
        let exited = child.wait().unwrap();
        let mut sent = Vec::new();
        let read = signal_with(&mut child, |pid| {
            sent.push(pid);
            Ok(())
        })
        .unwrap();
        assert_eq!(read, Some(exited));
        assert!(sent.is_empty(), "a reaped child was signalled: {sent:?}");

        let mut child = Command::new("sleep")
            .arg("10")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let read = signal_with(&mut child, |pid| {
            sent.push(pid);
            Ok(())
        })
        .unwrap();
        assert_eq!(read, None);
        assert_eq!(sent, [child.id()]);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The signal reaches a running child; the next call, once the child
    /// has exited by it, sends nothing and reads the same exit.
    #[test]
    #[cfg_attr(miri, ignore = "spawns a process, which Miri cannot run")]
    fn a_running_child_is_signalled_once() {
        let mut child = Command::new("sleep")
            .arg("10")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(signal(&mut child, "TERM").unwrap(), None);
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "no exit");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(!status.success());
        assert_eq!(signal(&mut child, "TERM").unwrap(), Some(status));
    }
}
