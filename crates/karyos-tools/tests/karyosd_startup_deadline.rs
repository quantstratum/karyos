// SPDX-License-Identifier: Apache-2.0

//! `karyosd`'s startup deadline (Linux; R-CORE-35, `quantstratum-docs:
//! karyos/design/ipc-admission-server.md`, "Readiness"; karyos#1356): a
//! start that ends past the driver's `startup_timeout` says so in the log,
//! after the start line. What `karyosd` does about a missed deadline
//! beyond that is karyos#1355's.
//!
//! One test, in a process of its own: it installs the process's log
//! subscriber after [`Daemon::start`], as the binary does.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use karyos_tools::args::Options;
use karyos_tools::daemon::{Daemon, Shutdown};

/// The start line, which runners wait for.
const STARTED: &str = "karyosd started";
/// The line of a missed startup deadline.
const MISSED: &str = "startup deadline missed";

/// The log, kept in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// What was logged since the last call.
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// A daemon's options on a directory of its own, with the driver's
/// startup deadline at `startup_timeout` ns when given.
fn options(name: &str, startup_timeout: Option<u64>) -> Options {
    let dir = std::env::temp_dir().join(format!(
        "karyosd-startup-deadline-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut options = Options::new(dir);
    options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
    if let Some(startup_timeout) = startup_timeout {
        options.driver.startup_timeout = startup_timeout;
    }
    options
}

/// A start within the deadline logs its start line and nothing about the
/// deadline. A start past it (a deadline of 1 ns, which the creation of
/// the driver alone outlasts) logs the start line, unchanged and first,
/// then the missed deadline as an error with the deadline; the daemon
/// runs and shuts down as before.
#[test]
fn a_start_past_the_startup_deadline_is_logged_after_the_start_line() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::INFO)
        .try_init()
        .unwrap();

    let in_time = options("in-time", None);
    let daemon = Daemon::start(&in_time).unwrap();
    daemon.log_started(&in_time);
    let text = captured.take();
    assert!(text.contains(STARTED), "{text}");
    assert!(!text.contains(MISSED), "{text}");
    assert_eq!(daemon.run(&AtomicBool::new(true)), Shutdown::Clean);
    let _ = captured.take();

    let late = options("late", Some(1));
    let daemon = Daemon::start(&late).unwrap();
    daemon.log_started(&late);
    let text = captured.take();
    let lines: Vec<&str> = text.lines().collect();
    let started = lines.iter().position(|line| line.contains(STARTED));
    let missed = lines.iter().position(|line| line.contains(MISSED));
    assert!(
        matches!((started, missed), (Some(started), Some(missed)) if started < missed),
        "{text}"
    );
    let line = lines[missed.unwrap()];
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("startup_timeout_ms=0"), "{line}");
    assert!(line.contains("startup_ms="), "{line}");
    assert_eq!(daemon.run(&AtomicBool::new(true)), Shutdown::Clean);

    for options in [in_time, late] {
        let _ = std::fs::remove_dir_all(&options.admission.dir);
    }
}
