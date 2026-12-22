// SPDX-License-Identifier: Apache-2.0

//! Waits of the log buffer tests that run on several threads.
//!
//! A thread that waits for a step of another one would wait for ever if that
//! one panicked first, and the failed test would hang instead of ending: a
//! CI job then holds its runner until its time limit (karyos#1518). Here a
//! panic of any member ends the wait of all the others.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Yields of a reader that falls behind on purpose under Miri, after each
/// message. With none, a `Relaxed` release of the loan word went unseen for
/// most Miri seeds, the default one included; with 16, nearly every seed sees
/// it, and the default one does.
const LAG: u32 = 16;

/// The threads of one test.
///
/// The flag is only read and written with `Relaxed`, so it orders nothing
/// between the threads and hides no data race from Miri.
#[derive(Clone, Default)]
pub(super) struct Team(Arc<AtomicBool>);

/// A thread's membership, held while it runs.
pub(super) struct Member(Team);

impl Team {
    /// Joins the calling thread: its panic is seen by every `wait`.
    #[must_use]
    pub(super) fn join(&self) -> Member {
        Member(self.clone())
    }

    /// One step of a wait: panics if a member failed, else yields.
    pub(super) fn wait(&self) {
        assert!(
            !self.0.load(Ordering::Relaxed),
            "another thread of this test failed"
        );
        std::thread::yield_now();
    }

    /// Lets the other members run for a while, so that the caller, a reader
    /// that bounds nobody, falls behind: the cleaner then reclaims the terms
    /// it is reading, which is the race these tests are for. Without it a
    /// reader that keeps up hardly ever meets the cleaner.
    pub(super) fn fall_behind(&self) {
        if cfg!(miri) {
            for _ in 0..LAG {
                self.wait();
            }
        }
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.0.store(true, Ordering::Relaxed);
        }
    }
}

#[test]
fn a_failed_thread_ends_the_waits_of_the_others() {
    let team = Team::default();
    let waiting = {
        let team = team.clone();
        std::thread::spawn(move || {
            let _member = team.join();
            loop {
                team.wait();
            }
        })
    };
    let failing = std::thread::spawn(move || {
        let _member = team.join();
        std::panic::resume_unwind(Box::new("fails"));
    });
    assert!(failing.join().is_err());
    assert!(waiting.join().is_err());
}
