// SPDX-License-Identifier: Apache-2.0

//! `karyosd`'s startup deadline (Linux; R-CORE-35, `quantstratum-docs:
//! karyos/design/ipc-admission-server.md`, "Readiness"; karyos#1355,
//! owner decision D82): a start that is not complete at the driver's
//! `startup_timeout` fails with [`StartError::StartupDeadline`], and
//! nothing is left running. This start has no Archive, so it finds its
//! deadline missed when it ends; `karyosd_archive.rs` has the start that
//! never ends.
//!
//! One test, in a process of its own: it installs the process's log
//! subscriber after [`Daemon::start`], as the binary does.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use karyos_tools::args::Options;
use karyos_tools::daemon::{Daemon, Shutdown, StartError};

/// The start line, which runners wait for.
const STARTED: &str = "karyosd started";
/// The text of a missed startup deadline.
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

/// A daemon's options on a directory of its own.
fn options(name: &str) -> Options {
    let dir = std::env::temp_dir().join(format!(
        "karyosd-startup-deadline-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut options = Options::new(dir);
    options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
    options
}

/// A start within the deadline logs its start line and nothing about the
/// deadline. A start past it (a deadline of 1 ns, which the creation of
/// the driver alone outlasts) is a start error that names the time taken
/// and the deadline; nothing was logged and nothing is left running: the
/// same directory starts again at once, which a live socket would refuse.
#[test]
fn a_start_past_the_startup_deadline_fails_and_leaves_nothing_running() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::INFO)
        .try_init()
        .unwrap();

    let mut options = options("late");
    options.driver.startup_timeout = 1;
    let error = Daemon::start(&options).unwrap_err();
    let StartError::StartupDeadline {
        elapsed,
        timeout,
        cycle_error,
        ref during,
    } = error
    else {
        panic!("{error:?}");
    };
    assert_eq!(timeout, 1);
    assert!(elapsed > timeout, "{elapsed}");
    assert_eq!(cycle_error, None);
    // No Archive: no step of its start to name (karyos#1422).
    assert_eq!(*during, None);
    let line = error.to_string();
    assert!(line.starts_with(MISSED), "{line}");
    assert!(line.ends_with("past --startup-timeout 1ns"), "{line}");
    assert_eq!(captured.take(), "");

    // In time, on the directory of the failed start.
    options.driver.startup_timeout = karyos_driver::DriverConfig::default().startup_timeout;
    let daemon = Daemon::start(&options).unwrap();
    daemon.log_started(&options);
    let text = captured.take();
    assert!(text.contains(STARTED), "{text}");
    assert!(!text.contains(MISSED), "{text}");
    assert_eq!(daemon.run(&AtomicBool::new(true)), Shutdown::Clean);

    let _ = std::fs::remove_dir_all(&options.admission.dir);
}
