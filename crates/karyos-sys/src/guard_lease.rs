// SPDX-License-Identifier: Apache-2.0

//! A managed guard's lease cell (`quantstratum-docs:
//! karyos/design/replicated-guards-delivery.md` §§1, 3, 4; karyos#683):
//! beside a managed guard's word, the **cutoff** on the host's monotonic
//! clock and the **latch**, a sticky flag with a generation.
//!
//! - **Owner.** Only the driver writes a cell, on its control path, and
//!   only inside [`LeaseCell::write`], which also covers the guard's word:
//!   every change of the word, the cutoff or the latch of a managed guard
//!   happens between the cell's sequence going odd and back to even.
//! - **Readers.** A sender reads the word, the cutoff and the latch in one
//!   sequence-locked read ([`LeaseCell::read`]). A read that overlaps a
//!   write, or that cannot complete, is not consistent, and the reader
//!   treats the guard as closed for that check.
//! - **Encoding.** The cutoff word holds the cutoff plus one, 0 for none
//!   (no cutoff: nothing may be open). The latch word holds
//!   `generation << 1 | latched`. A generation at its end keeps its value
//!   (checked, never wrapped); a cell whose generation cannot rise stays
//!   latched for good.
//!
//! The cell is driver-private: it is not part of the guard region a client
//! maps, whose layout is unchanged.

use crate::sync::{AtomicU64, Ordering, fence};

/// A cell's contents, as one consistent read saw them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// The guard word read with the cell.
    pub word: u64,
    /// The cutoff, host time; `None` for none.
    pub cutoff: Option<u64>,
    /// Whether the latch is set.
    pub latched: bool,
    /// The latch generation.
    pub generation: u64,
}

impl Lease {
    /// Whether exposure under open epoch `epoch` is allowed at host time
    /// `now`: the word is exactly `(epoch, Open)`, the latch is clear and
    /// `now` is before the cutoff.
    #[must_use]
    pub fn admits(&self, epoch: u64, now: u64) -> bool {
        crate::guard::encode(crate::guard::GuardState { epoch, open: true })
            .is_some_and(|open| self.word == open)
            && !self.latched
            && self.cutoff.is_some_and(|cutoff| now < cutoff)
    }
}

/// The values a write leaves in the cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseState {
    /// The cutoff, host time; `None` for none.
    pub cutoff: Option<u64>,
    /// Whether the latch is set.
    pub latched: bool,
    /// The latch generation.
    pub generation: u64,
}

/// A late exposure a sender reported (design §4): checked at `t0` under
/// `cutoff`, and the send returned at `t1`; a reading that could not be
/// taken is `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breach {
    /// Host time of the check that permitted the batch.
    pub t0: u64,
    /// Host time after it returned.
    pub t1: u64,
    /// The cutoff the batch was checked under.
    pub cutoff: u64,
}

/// A managed guard's lease cell (see the module).
#[derive(Debug)]
pub struct LeaseCell {
    sequence: AtomicU64,
    cutoff: AtomicU64,
    latch: AtomicU64,
    /// Late exposures its senders reported (design §4), counted, never
    /// wrapped; the last one's times beside it. Senders write these, the
    /// driver reads them: they are not the owner's sequenced state.
    breaches: AtomicU64,
    breach_t0: AtomicU64,
    breach_t1: AtomicU64,
    breach_cutoff: AtomicU64,
}

impl Default for LeaseCell {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseCell {
    /// A cell latched at generation 0, with no cutoff: a managed guard
    /// starts closed and latched (design §6, Restart).
    #[must_use]
    pub fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            cutoff: AtomicU64::new(0),
            latch: AtomicU64::new(1),
            breaches: AtomicU64::new(0),
            breach_t0: AtomicU64::new(0),
            breach_t1: AtomicU64::new(0),
            breach_cutoff: AtomicU64::new(0),
        }
    }

    /// The cell's state, as its owner reads it.
    #[must_use]
    pub fn state(&self) -> LeaseState {
        let cutoff = self.cutoff.load(Ordering::Relaxed);
        let latch = self.latch.load(Ordering::Relaxed);
        LeaseState {
            cutoff: cutoff.checked_sub(1),
            latched: latch & 1 == 1,
            generation: latch >> 1,
        }
    }

    /// Changes the cell, and the guard's `word` with it, as one sequenced
    /// write: `change` gets the guard's word and the current state, may
    /// move the word through the guard's owner functions, and returns the
    /// state to store with what it returns. Owner only.
    pub fn write<T>(
        &self,
        word: &AtomicU64,
        change: impl FnOnce(&AtomicU64, LeaseState) -> (LeaseState, T),
    ) -> T {
        let sequence = self.sequence.load(Ordering::Relaxed);
        // Odd while the write is in progress: a reader that saw this, or
        // that sees the sequence change, retries or refuses.
        self.sequence
            .store(sequence.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let (state, out) = change(word, self.state());
        let cutoff = state.cutoff.map_or(0, |cutoff| cutoff.saturating_add(1));
        // A generation past what the word holds keeps its value.
        let generation = state.generation.min(u64::MAX >> 1);
        self.cutoff.store(cutoff, Ordering::Relaxed);
        self.latch.store(
            generation << 1 | u64::from(state.latched),
            Ordering::Relaxed,
        );
        self.sequence
            .store(sequence.wrapping_add(2), Ordering::Release);
        out
    }

    /// A sender reports a late exposure (design §4): the driver latches on
    /// its next duty. Any thread; the count keeps its value at its end.
    pub fn report_breach(&self, breach: Breach) {
        self.breach_t0.store(breach.t0, Ordering::Relaxed);
        self.breach_t1.store(breach.t1, Ordering::Relaxed);
        self.breach_cutoff.store(breach.cutoff, Ordering::Relaxed);
        // A compare-exchange loop, not `try_update`: loom's atomics (the
        // `loom` gate) do not have it.
        let mut count = self.breaches.load(Ordering::Relaxed);
        while let Err(seen) = self.breaches.compare_exchange_weak(
            count,
            count.saturating_add(1),
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            count = seen;
        }
    }

    /// The late exposures reported so far, and the last one's times
    /// (a report racing this read may mix two reports' times; the count is
    /// what the driver acts on).
    #[must_use]
    pub fn breaches(&self) -> (u64, Breach) {
        let count = self.breaches.load(Ordering::Acquire);
        (
            count,
            Breach {
                t0: self.breach_t0.load(Ordering::Relaxed),
                t1: self.breach_t1.load(Ordering::Relaxed),
                cutoff: self.breach_cutoff.load(Ordering::Relaxed),
            },
        )
    }

    /// The word, the cutoff and the latch in one sequence-locked read;
    /// `None` when the read overlapped a write, which the reader treats as
    /// a closed guard.
    #[must_use]
    pub fn read(&self, word: &AtomicU64) -> Option<Lease> {
        self.read_with(|| Some(word.load(Ordering::Acquire)))
    }

    /// [`LeaseCell::read`] with the word loaded by `load_word`, with
    /// acquire semantics (a view of the guard region); `None` also when
    /// the word cannot be loaded.
    #[must_use]
    pub fn read_with(&self, load_word: impl FnOnce() -> Option<u64>) -> Option<Lease> {
        let first = self.sequence.load(Ordering::Acquire);
        if first % 2 == 1 {
            return None;
        }
        let value = load_word()?;
        let cutoff = self.cutoff.load(Ordering::Relaxed);
        let latch = self.latch.load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        let second = self.sequence.load(Ordering::Relaxed);
        (first == second).then(|| Lease {
            word: value,
            cutoff: cutoff.checked_sub(1),
            latched: latch & 1 == 1,
            generation: latch >> 1,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::guard;

    #[test]
    fn a_new_cell_is_latched_without_a_cutoff_and_admits_nothing() {
        let word = AtomicU64::new(guard::created());
        let cell = LeaseCell::new();
        let lease = cell.read(&word).unwrap();
        assert_eq!(
            lease,
            Lease {
                word: guard::created(),
                cutoff: None,
                latched: true,
                generation: 0,
            }
        );
        assert!(!lease.admits(1, 0));
    }

    #[test]
    fn an_open_word_under_a_live_cutoff_and_a_clear_latch_admits_its_epoch_only() {
        let word = AtomicU64::new(guard::created());
        let cell = LeaseCell::new();
        let epoch = cell.write(&word, |word, state| {
            let epoch = guard::reopen(word, 1).unwrap();
            (
                LeaseState {
                    cutoff: Some(100),
                    latched: false,
                    ..state
                },
                epoch,
            )
        });
        let lease = cell.read(&word).unwrap();
        assert!(lease.admits(epoch, 99));
        assert!(!lease.admits(epoch, 100), "at the cutoff");
        assert!(!lease.admits(epoch + 2, 50), "another epoch");
        cell.write(&word, |_, state| {
            (
                LeaseState {
                    latched: true,
                    generation: state.generation + 1,
                    ..state
                },
                (),
            )
        });
        let lease = cell.read(&word).unwrap();
        assert!(!lease.admits(epoch, 50), "latched");
        assert_eq!(lease.generation, 1);
    }

    #[test]
    fn the_largest_cutoff_and_generation_keep_their_value() {
        let word = AtomicU64::new(guard::created());
        let cell = LeaseCell::new();
        cell.write(&word, |_, _| {
            (
                LeaseState {
                    cutoff: Some(u64::MAX),
                    latched: false,
                    generation: u64::MAX,
                },
                (),
            )
        });
        let state = cell.state();
        assert_eq!(state.cutoff, Some(u64::MAX - 1));
        assert_eq!(state.generation, u64::MAX >> 1);
    }
}
