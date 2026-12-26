// SPDX-License-Identifier: Apache-2.0

//! The time a role's thread waited, which a benchmark leaves out of the
//! cost of its duty (karyos#1637): for the receive shards to find their
//! sockets empty, and for jobs that a verifier has claimed.

use core::cell::Cell;
use std::time::Instant;

/// Nanoseconds this thread waited since [`take`] was last called.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waited {
    /// In `ShardSet::quiet`.
    pub(crate) quiet_ns: u64,
    /// In the `take_waiting` of the shards or of the pool, without the jobs
    /// that the role ran itself meanwhile.
    pub(crate) jobs_ns: u64,
}

thread_local! {
    static WAITED: Cell<Waited> = const { Cell::new(Waited { quiet_ns: 0, jobs_ns: 0 }) };
}

/// The waits of this thread since the last call, taken.
pub(crate) fn take() -> Waited {
    WAITED.take()
}

fn between(from: Instant, to: Instant) -> u64 {
    u64::try_from(to.duration_since(from).as_nanos()).unwrap()
}

/// Runs `wait`, a wait for the shards.
pub(crate) fn quiet<R>(wait: impl FnOnce() -> R) -> R {
    let from = Instant::now();
    let result = wait();
    let mut waited = WAITED.get();
    waited.quiet_ns += between(from, Instant::now());
    WAITED.set(waited);
    result
}

/// One wait for jobs: from the first look that found none done until one is,
/// without the jobs that the role ran itself.
#[derive(Debug, Default)]
pub(crate) struct JobWait {
    began: Option<Instant>,
    looked: Option<Instant>,
}

impl JobWait {
    /// No job was done at this look.
    pub(crate) fn look(&mut self) {
        let now = Instant::now();
        let _ = self.began.get_or_insert(now);
        self.looked = Some(now);
    }

    /// The role ran a job itself after the last look: the wait ended there.
    pub(crate) fn ran(&mut self) {
        if let Some(looked) = self.looked.take() {
            self.end(looked);
        }
    }

    fn end(&mut self, at: Instant) {
        if let Some(began) = self.began.take() {
            let mut waited = WAITED.get();
            waited.jobs_ns += between(began, at);
            WAITED.set(waited);
        }
    }
}

impl Drop for JobWait {
    fn drop(&mut self) {
        self.end(Instant::now());
    }
}

#[test]
fn a_wait_counts_once_and_without_the_work_of_the_role() {
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(20);
    let pause = u64::try_from(PAUSE.as_nanos()).unwrap();
    let _ = take();
    drop(JobWait::default());
    assert_eq!(take(), Waited::default(), "no wait began");

    let mut wait = JobWait::default();
    let began = Instant::now();
    wait.look();
    std::thread::sleep(PAUSE);
    wait.look();
    let looked = Instant::now();
    // A job that the role runs itself.
    std::thread::sleep(PAUSE);
    wait.ran();
    let first = take();
    assert!(first.jobs_ns >= pause, "the second look began no new wait");
    assert!(first.jobs_ns <= between(began, looked), "{first:?}");
    drop(wait);
    assert_eq!(take(), Waited::default(), "it had ended");

    let mut wait = JobWait::default();
    wait.look();
    std::thread::sleep(PAUSE);
    drop(wait);
    let second = take();
    assert!(
        second.jobs_ns >= pause && second.quiet_ns == 0,
        "{second:?}"
    );

    quiet(|| std::thread::sleep(PAUSE));
    let third = take();
    assert!(third.quiet_ns >= pause && third.jobs_ns == 0, "{third:?}");
}
