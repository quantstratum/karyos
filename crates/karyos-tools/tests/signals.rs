// SPDX-License-Identifier: Apache-2.0

//! The stop signals of a daemon that is built on this crate (karyos#1670),
//! with public items only: each signal goes to a child process, which has to
//! end in order.

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Set in the child process only.
const CHILD: &str = "KARYOS_TEST_STOP_FLAG_CHILD";
const READY: &str = "the flag is registered";
const STOPPED: &str = "the flag is set";
/// The child ends by itself then, also if its parent is gone.
const BOUND: Duration = Duration::from_secs(60);

/// Ends and reaps the child, also when the test panics.
struct Spawned(Child);

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The child process of the test below. Does nothing in any other run.
#[test]
fn child_waits_for_the_flag() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let first = karyos_tools::signals::stop_flag().unwrap();
    let second = karyos_tools::signals::stop_flag().unwrap();
    assert!(!first.load(Ordering::Relaxed), "set before a signal");
    writeln!(std::io::stdout(), "{READY}").unwrap();
    let start = Instant::now();
    while !(first.load(Ordering::Relaxed) && second.load(Ordering::Relaxed)) {
        assert!(start.elapsed() < BOUND, "no signal came");
        std::thread::sleep(Duration::from_millis(1));
    }
    writeln!(std::io::stdout(), "{STOPPED}").unwrap();
}

#[test]
fn each_signal_sets_the_flag_and_the_process_ends_in_order() {
    for name in ["TERM", "INT"] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_waits_for_the_flag", "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = Spawned(child);
        let mut output = BufReader::new(child.0.stdout.take().unwrap());
        // The harness can write its own text on the same line.
        let mut line = String::new();
        while !line.contains(READY) {
            line.clear();
            assert_ne!(output.read_line(&mut line).unwrap(), 0, "it ended early");
        }
        let exited = karyos_sys::test_signal::signal(&mut child.0, name).unwrap();
        assert_eq!(exited, None, "the child exited before SIG{name}");
        // To the end of the child, which has a bound of its own.
        let mut rest = String::new();
        output.read_to_string(&mut rest).unwrap();
        let status = child.0.wait().unwrap();
        assert_eq!(status.code(), Some(0), "SIG{name}: {status}\n{rest}");
        assert!(rest.contains(STOPPED), "SIG{name}: {rest}");
    }
}
