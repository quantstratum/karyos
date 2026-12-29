// SPDX-License-Identifier: Apache-2.0

//! The stop signals of a daemon: `SIGTERM` and `SIGINT` only set a flag
//! (`signal_hook::flag`), which the loop of the daemon polls.

use std::ffi::c_int;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use signal_hook::consts::signal::{SIGINT, SIGTERM};

/// A flag that `SIGTERM` and `SIGINT` set, for
/// [`Daemon::run`](crate::daemon::Daemon::run).
///
/// Call it before the driver exists, so that a signal during the startup
/// starts the shutdown at once. From then on neither signal ends the process
/// by itself, not even a second one: the process has to poll the flag. The
/// handlers stay until it ends. Each call gives a flag of its own, and a
/// signal sets them all.
///
/// This entry point has no version, unlike the backend contract: a release may
/// change it, and its changelog says what to write instead (ADR-0147).
///
/// # Errors
///
/// The error of the system if a handler cannot be installed. One of the two
/// may be installed then, with a flag that nobody has: end the process.
pub fn stop_flag() -> io::Result<Arc<AtomicBool>> {
    flag_of(&[SIGTERM, SIGINT])
}

/// A flag that each of `signals` sets.
fn flag_of(signals: &[c_int]) -> io::Result<Arc<AtomicBool>> {
    let flag = Arc::new(AtomicBool::new(false));
    for signal in signals {
        signal_hook::flag::register(*signal, Arc::clone(&flag))?;
    }
    Ok(flag)
}

#[cfg(test)]
mod tests {
    use signal_hook::consts::signal::SIGWINCH;

    use super::*;

    #[test]
    fn a_failed_registration_is_an_error() {
        // No system has a signal of the highest number. The other one does
        // nothing by default, so that this process still ends on SIGTERM.
        for signals in [[c_int::MAX, SIGWINCH], [SIGWINCH, c_int::MAX]] {
            assert!(flag_of(&signals).is_err(), "{signals:?}");
        }
    }
}
