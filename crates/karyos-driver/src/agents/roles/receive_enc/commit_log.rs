// SPDX-License-Identifier: Apache-2.0

//! The role's log of recent commits of shard jobs, which attributes a
//! too-old refusal (tests only; karyos#650).
//!
//! ADR-0127 decision 5 keeps a verified job from committing while a job of
//! another lane dispatched before it is a replay window or more behind it.
//! A datagram one shard has received but not yet dispatched is not
//! protected: a datagram another shard received after it but dispatched
//! first (numbered before it) may commit a window past it, and it is then
//! refused as too old and repaired. With decision 5 holding, that is the
//! only way a shard job becomes too old, so a too-old refusal of job `S`
//! is attributed exactly when a commit of a job numbered before `S`, in
//! its replay context, carried a sequence a window or more ahead of `S`'s.
//! The R4 runs fail on any other.

use karyos_protocol::protection::replay::WINDOW;

/// Recent commits of shard jobs: replay context, dispatch number,
/// sequence. A ring of [`CommitLog::CAPACITY`] once reserved; nothing is
/// recorded before. Records and queries allocate nothing.
#[derive(Debug, Default)]
pub(crate) struct CommitLog {
    entries: Vec<(u64, u64, u64)>,
    next: usize,
}

impl CommitLog {
    /// Commits kept: about 65 ms at 1 000 000 commits a second, far more
    /// than a datagram waits between its receive and its recheck.
    pub(crate) const CAPACITY: usize = 1 << 16;

    /// Reserves the ring (control path).
    pub(crate) fn reserve(&mut self) {
        if self.entries.capacity() < Self::CAPACITY {
            self.entries = Vec::with_capacity(Self::CAPACITY);
            self.next = 0;
        }
    }

    /// The role committed the shard job numbered `number`, of sequence
    /// `seq` in replay context `context`.
    pub(crate) fn record(&mut self, context: u64, number: u64, seq: u64) {
        if self.entries.len() < self.entries.capacity() {
            self.entries.push((context, number, seq));
            return;
        }
        let at = self.next % self.entries.len().max(1);
        if let Some(entry) = self.entries.get_mut(at) {
            *entry = (context, number, seq);
            self.next = at.wrapping_add(1);
        }
    }

    /// Whether a recorded commit of a job numbered before `number`, in
    /// `context`, carried a sequence a replay window or more ahead of
    /// `seq`: the push-out of a datagram received before its dispatch.
    pub(crate) fn pushed_by_earlier(&self, context: u64, number: u64, seq: u64) -> bool {
        let limit = seq.saturating_add(WINDOW);
        self.entries
            .iter()
            .any(|&(entry_context, entry_number, entry_seq)| {
                entry_context == context && entry_number < number && entry_seq >= limit
            })
    }
}

#[cfg(test)]
mod tests {
    use karyos_sys::alloc_count::count_allocations;

    use super::*;

    /// S (sequence 100, numbered 7) was received first but dispatched after
    /// J (numbered 5, sequence a window ahead), which committed: attributed.
    #[test]
    fn a_push_out_by_a_job_dispatched_first_is_attributed() {
        let mut log = CommitLog::default();
        log.reserve();
        log.record(1, 5, 100 + WINDOW);
        assert!(log.pushed_by_earlier(1, 7, 100));
    }

    /// Not attributed: the pushing job was numbered after S (decision 5
    /// forbids it), was inside S's window, or was of another context.
    #[test]
    fn any_other_push_out_is_not_attributed() {
        let mut log = CommitLog::default();
        log.reserve();
        log.record(1, 9, 100 + WINDOW);
        log.record(1, 5, 100 + WINDOW - 1);
        log.record(2, 5, 100 + WINDOW);
        assert!(!log.pushed_by_earlier(1, 7, 100));
        assert!(!log.pushed_by_earlier(1, 5, 100), "not itself");
    }

    /// The ring keeps its last CAPACITY commits and allocates nothing once
    /// reserved; before, it records nothing.
    #[test]
    fn the_ring_keeps_its_last_commits_without_allocating() {
        let mut unreserved = CommitLog::default();
        let ((), allocations) = count_allocations(|| unreserved.record(1, 1, 1));
        assert_eq!(allocations, 0);
        assert!(unreserved.entries.is_empty());
        let mut log = CommitLog::default();
        log.reserve();
        let total = u64::try_from(CommitLog::CAPACITY).unwrap() + 10;
        let ((), allocations) = count_allocations(|| {
            for number in 0..total {
                log.record(1, number, 100 + WINDOW + number);
            }
        });
        assert_eq!(allocations, 0);
        assert_eq!(log.entries.len(), CommitLog::CAPACITY);
        // The first ten are gone; the eleventh is kept.
        assert!(!log.pushed_by_earlier(1, 10, 100 + 9));
        let (kept, allocations) = count_allocations(|| log.pushed_by_earlier(1, 11, 100 + 10));
        assert!(kept);
        assert_eq!(allocations, 0);
    }
}
