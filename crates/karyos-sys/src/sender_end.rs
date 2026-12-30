// SPDX-License-Identifier: Apache-2.0

//! How the sender gate of a guard ended (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, "Ended senders"; karyos#1758).
//!
//! The gate's [`AppliedEpoch`] cell says how much work it has in flight. After its
//! end nobody writes the cell any more, so the owner of the guard also has to know
//! that what it reads there is the last publication, and what that work is. The
//! sender tells it here, once, and later tells which parts of the work are over.
//!
//! - **Writer.** The sender alone. It publishes the cell for the last time, stores the
//!   epoch of each part (Relaxed), and then the seal with Release. Each part whose
//!   queues have all closed later sets its bit with Release.
//! - **Reader.** Loads the state with Acquire, and only after it the epochs (Relaxed)
//!   and the cell. A state with the seal shows it the last publication and the epochs,
//!   and one with a bit all that the sender did to those queues before. A cell read
//!   before the seal can be an earlier publication, with less in flight.
//!
//! So [`SenderEnd::tell`] and [`SenderEnd::read`] take the write and the read of the
//! cell, and give them their place in that order.
//!
//! [`AppliedEpoch`]: crate::applied_epoch::AppliedEpoch

use core::num::NonZeroU32;

use crate::sync::{AtomicU64, Ordering};

/// The end is told: the cell and the epochs do not change any more.
const SEALED: u64 = 1 << 63;

/// The end of one sender, whose work has at most `PARTS` parts, fewer than 64.
#[derive(Debug)]
pub struct SenderEnd<const PARTS: usize> {
    /// The epoch of each part in flight at the end; 0 for none.
    epochs: [AtomicU64; PARTS],
    /// A bit for each part whose queues have closed since, and [`SEALED`].
    state: AtomicU64,
    /// Loom only: the variants of the negative controls.
    #[cfg(loom)]
    control: EndControl,
}

/// Loom only: how a negative control weakens the end.
#[cfg(loom)]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndControl {
    /// The production orders.
    None,
    /// The epochs and the seal stored before the last publication of the cell.
    SealBeforeCell,
    /// The seal stored Relaxed: it publishes nothing.
    RelaxedSeal,
    /// The reader reads the cell before the seal.
    CellReadFirst,
    /// The bit of a part set Relaxed: it does not show that its queues closed.
    RelaxedClosed,
}

/// What a told end says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToldEnd<const PARTS: usize> {
    epochs: [Option<NonZeroU32>; PARTS],
    closed: u64,
}

impl<const PARTS: usize> Default for SenderEnd<PARTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const PARTS: usize> SenderEnd<PARTS> {
    /// The end of a sender that still runs.
    #[must_use]
    pub fn new() -> Self {
        const {
            assert!(PARTS < 64, "a bit for each part and the seal");
        }
        Self {
            epochs: core::array::from_fn(|_| AtomicU64::new(0)),
            state: AtomicU64::new(0),
            #[cfg(loom)]
            control: EndControl::None,
        }
    }

    /// Loom only: the end with the order of a negative control.
    #[cfg(loom)]
    #[doc(hidden)]
    #[must_use]
    pub fn with_control(control: EndControl) -> Self {
        Self {
            control,
            ..Self::new()
        }
    }

    /// The sender, once: `publish_last` publishes its cell for the last time, with the
    /// work in flight of `parts`, each in its epoch.
    pub fn tell(&self, parts: [Option<NonZeroU32>; PARTS], publish_last: impl FnOnce()) {
        #[cfg(not(loom))]
        let (seal_first, order) = (false, Ordering::Release);
        #[cfg(loom)]
        let (seal_first, order) = match self.control {
            EndControl::SealBeforeCell => (true, Ordering::Release),
            EndControl::RelaxedSeal => (false, Ordering::Relaxed),
            _ => (false, Ordering::Release),
        };
        let seal = || {
            for (slot, epoch) in self.epochs.iter().zip(parts) {
                let epoch = epoch.map_or(0, |epoch| u64::from(epoch.get()));
                slot.store(epoch, Ordering::Relaxed);
            }
            self.state.store(SEALED, order);
        };
        if seal_first {
            seal();
            publish_last();
        } else {
            publish_last();
            seal();
        }
    }

    /// The sender, after it told the end: every queue that had work of `part` closed.
    pub fn part_closed(&self, part: usize) {
        #[cfg(not(loom))]
        let order = Ordering::Release;
        #[cfg(loom)]
        let order = if self.control == EndControl::RelaxedClosed {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        if part < PARTS {
            self.state.fetch_or(1 << part, order);
        }
    }

    /// Whether the end is told. What is read of the cell after `true` is its last
    /// publication.
    #[must_use]
    pub fn told(&self) -> bool {
        self.state.load(Ordering::Acquire) & SEALED != 0
    }

    /// The owner: the told end with what `read_cell` reads of the cell, its last
    /// publication; `None` while the end is not told, and the cell is not read then.
    #[must_use]
    pub fn read<R>(&self, read_cell: impl FnOnce() -> R) -> Option<(ToldEnd<PARTS>, R)> {
        #[cfg(loom)]
        if self.control == EndControl::CellReadFirst {
            let cell = read_cell();
            return self.load().map(|end| (end, cell));
        }
        let end = self.load()?;
        Some((end, read_cell()))
    }

    fn load(&self) -> Option<ToldEnd<PARTS>> {
        let state = self.state.load(Ordering::Acquire);
        if state & SEALED == 0 {
            return None;
        }
        let epochs = core::array::from_fn(|part| {
            let epoch = self.epochs.get(part)?.load(Ordering::Relaxed);
            u32::try_from(epoch).ok().and_then(NonZeroU32::new)
        });
        Some(ToldEnd {
            epochs,
            closed: state & !SEALED,
        })
    }
}

impl<const PARTS: usize> ToldEnd<PARTS> {
    /// Whether nothing is left of the `in_flight` that the last publication says: each
    /// part has closed, or is `over`, which is asked with its number and its epoch.
    /// Work that no part names is never settled.
    pub fn settled(&self, in_flight: u64, over: impl Fn(usize, NonZeroU32) -> bool) -> bool {
        let named = || {
            let parts = self.epochs.iter().enumerate();
            parts.filter_map(|(part, epoch)| epoch.map(|epoch| (part, epoch)))
        };
        in_flight == 0
            || (named().next().is_some()
                && named().all(|(part, epoch)| self.closed & (1 << part) != 0 || over(part, epoch)))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn epoch(epoch: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(epoch)
    }

    #[test]
    fn an_end_that_is_not_told_says_nothing() {
        let end = SenderEnd::<2>::new();
        assert!(!end.told());
        assert_eq!(end.read(|| panic!("the cell is not read")), None::<(_, ())>);
    }

    #[test]
    fn the_cell_is_published_before_the_seal() {
        let end = SenderEnd::<2>::new();
        end.tell([epoch(3), None], || assert!(!end.told()));
        assert!(end.told());
    }

    #[test]
    fn each_part_settles_by_its_queues_or_by_its_epoch() {
        let end = SenderEnd::<3>::new();
        end.tell([epoch(3), None, epoch(5)], || ());
        let (told, cell) = end.read(|| 7).unwrap();
        assert_eq!(cell, 7);
        assert!(told.settled(0, |_, _| false), "nothing was in flight");
        assert!(!told.settled(1, |_, _| false));
        assert!(!told.settled(1, |part, _| part == 0), "both parts");
        assert!(told.settled(1, |part, epoch| (part, epoch.get()) == (0, 3) || part == 2));
        end.part_closed(2);
        let (told, ()) = end.read(|| ()).unwrap();
        assert!(!told.settled(1, |_, _| false));
        assert!(told.settled(1, |part, _| part == 0));
        // A number that is no part changes nothing, the seal included.
        end.part_closed(63);
        assert_eq!(end.read(|| ()).unwrap().0, told);
    }

    #[test]
    fn work_without_a_part_is_never_settled() {
        let end = SenderEnd::<2>::new();
        end.tell([None; 2], || ());
        let (told, ()) = end.read(|| ()).unwrap();
        assert!(!told.settled(1, |_, _| true));
    }
}
