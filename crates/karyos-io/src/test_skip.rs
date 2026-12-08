// SPDX-License-Identifier: Apache-2.0

//! How a test of this crate says that it did not run its assertions
//! (karyos#1401).
//!
//! libtest prints `ok` for a test that returns early, and keeps what a
//! passing test prints with `eprintln!` to itself: a skip said that way
//! reads as a pass in every log. [`skipped`] writes its line on the
//! process's standard error directly, which libtest does not capture, so
//! the line is in the log of every run. `scripts/linux-gate.sh` counts
//! these lines by family after the workspace run, and fails a step that
//! was given what its tests need and still prints one.

use std::io::Write as _;

/// Writes `KARYOS-SKIP <family>: <test>: <reason>` on standard error.
///
/// `family` names what the test lacked: `io_uring`, `xdp`, `etf`, or
/// `host` for what a host may not have (IPv6 on its loopback, a
/// multicast route). The test is the thread's name: libtest gives a
/// test's thread the test's path, unless it runs the tests on one
/// thread.
pub(crate) fn skipped(family: &str, reason: impl core::fmt::Display) {
    let thread = std::thread::current();
    let test = thread.name().unwrap_or("?");
    // One write of the whole line: the lines of tests that run together
    // do not mix. A diagnostic that cannot be written fails no test.
    let line = format!("KARYOS-SKIP {family}: {test}: {reason}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
}
