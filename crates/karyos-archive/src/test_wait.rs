// SPDX-License-Identifier: Apache-2.0

//! Waits of the tests on work another thread does, which often ends in a
//! sync of the disk. A slow disk, under the rest of the suite, can hold a
//! healthy recording for seconds, so these waits share one limit far above
//! that (karyos#1691). It only stops a test that hangs: a wait returns as
//! soon as what it waits for is there. A time that is itself what a test
//! checks is written in that test, not here.

#![allow(clippy::panic, reason = "test helpers, as ADR-0007 allows in tests")]

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// How long a test waits before it takes the work for hung.
pub(crate) const HANG_LIMIT: Duration = Duration::from_secs(60);

/// Polls until `ready` returns a value; fails with `what`, at the caller's
/// line, past [`HANG_LIMIT`]. Bounded by a deadline, not a count of polls: a
/// loaded host stretches each sleep (karyos#1067).
#[track_caller]
pub(crate) fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let begun = Instant::now();
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(begun.elapsed() < HANG_LIMIT, "{what} in {HANG_LIMIT:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Polls until `done`; fails with `what` past [`HANG_LIMIT`].
#[track_caller]
pub(crate) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    wait_for(what, || done().then_some(()));
}

/// The next message of a stream that ends when its sender drops it:
/// `None` at that end. A stream that stays open and silent past
/// [`HANG_LIMIT`] fails.
#[track_caller]
pub(crate) fn next_or_end<T>(stream: &Receiver<T>) -> Option<T> {
    match stream.recv_timeout(HANG_LIMIT) {
        Ok(message) => Some(message),
        Err(RecvTimeoutError::Disconnected) => None,
        Err(RecvTimeoutError::Timeout) => {
            panic!("no message and no end of the stream in {HANG_LIMIT:?}")
        }
    }
}
