// SPDX-License-Identifier: Apache-2.0

//! A sender's applied guard epoch (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, "The sender gate and applied
//! epoch" and "The effective-close acknowledgement").
//!
//! The sender serving a guard publishes, each time its gate observes a
//! guard epoch above the one it applied, that epoch together with the last
//! positions it submitted per lane under the previous epoch, and the
//! backend work it still has in flight (`quantstratum-docs:
//! karyos/design/driver-network-agents.md`, DN-7); it publishes again as
//! that work drains. The guard's
//! owner reads the pair to build the effective-close acknowledgement: a
//! sender is applied for close epoch `c` once its applied epoch is at
//! least `c`, and the positions it reports are those of that same
//! publication, never of a later one.
//!
//! The cell is a sequence lock with a single writer, the sender:
//!
//! - **Writer.** Stores the sequence odd (Relaxed), then a Release fence,
//!   then the positions and the epoch (Relaxed), then the sequence even
//!   with Release. The fence keeps the field stores after the odd
//!   sequence; the even store publishes them.
//! - **Reader.** Loads the sequence with Acquire (odd: a publication is in
//!   progress, try again), the epoch and the positions (Relaxed), an
//!   Acquire fence, and the sequence again (Relaxed). Equal sequences mean
//!   the fields were all written by the publication that the first load
//!   saw completed; anything else is a torn read, and the reader tries
//!   again.
//!
//! The sequence is a counter of publications that wraps by design and is
//! compared for equality only, as the positions epoch is. A torn read could
//! pass for a whole one if 2^63 publications or more came during it, which is assumed
//! not to happen.
//!
//! **Several destinations** (ADR-0151). The cell of a sender with a fan-out also
//! has a row for each membership ([`MembershipRow`]), with room for them from the
//! start ([`Memberships::new`]). They are written inside the same
//! sequence, so the rows, the epoch and the work in flight that a reader accepts
//! are of one publication. A publication stores only the rows that changed
//! ([`Memberships`]): the others hold what an earlier one stored, and that is
//! what this one says of them too.

mod memberships;

pub use memberships::{
    CopiedRows, MembershipError, MembershipId, MembershipRow, Memberships, ProvenRun,
};

use memberships::RowCell;

use crate::frame::Lane;
use crate::sync::{AtomicU64, Ordering, fence};

/// Lanes a publication carries.
const LANES: usize = Lane::COUNT as usize;

/// One applied epoch, the last positions submitted per lane under the
/// epoch before it, and the work still in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// The guard epoch the sender applied; 0 before any.
    pub epoch: u64,
    /// The last position submitted per lane under the previous epoch.
    pub positions: [u64; LANES],
    /// Backend work in flight as the gate counts it: items exposed and not
    /// yet reported, and items whose exposure is unproven (`Unknown`) until
    /// the control path resolves them (`quantstratum-docs:
    /// karyos/design/driver-network-agents.md`, DN-7).
    pub in_flight: u64,
}

/// Why an attempt to read the cell gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// A publication was in progress when the attempt began.
    InProgress,
    /// One began, or also ended, during the attempt.
    Changed,
}

/// The cell, in memory the sender writes and the owner reads.
#[derive(Debug)]
pub struct AppliedEpoch {
    sequence: AtomicU64,
    epoch: AtomicU64,
    positions: [AtomicU64; LANES],
    in_flight: AtomicU64,
    /// Ended memberships whose row is gone.
    forgotten: AtomicU64,
    /// Two for each destination, so that as many ended memberships as served
    /// ones have a row; none without a fan-out.
    rows: Box<[RowCell]>,
    /// Loom only: the negative controls' variants of the writer.
    #[cfg(loom)]
    control: WriterControl,
}

/// Loom only: how a negative control weakens the writer.
#[cfg(loom)]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterControl {
    /// The production writer.
    None,
    /// The even sequence stored Relaxed: nothing publishes the fields.
    RelaxedRelease,
    /// The fields stored before the odd sequence, with no fence: a reader
    /// can see the old sequence with new fields.
    FieldsBeforeSequence,
    /// The in-flight count stored after the even sequence, outside the
    /// lock: a reader can pair it with another publication.
    InFlightOutsideSequence,
    /// The rows stored after the even sequence, outside the lock: a reader
    /// can pair them with another publication.
    RowsOutsideSequence,
}

impl Default for AppliedEpoch {
    fn default() -> Self {
        Self::new()
    }
}

impl AppliedEpoch {
    /// A cell with nothing applied, and no room for rows.
    #[must_use]
    pub fn new() -> Self {
        Self::with_destinations(0)
    }

    /// A cell with nothing applied, of a sender that serves at most
    /// `destinations` at a time. It has room for as many rows of ended
    /// memberships besides. Only [`Memberships`] makes one, for itself.
    fn with_destinations(destinations: u8) -> Self {
        let served = (0..destinations).map(|_| RowCell::default());
        let ended = (0..destinations).map(|_| RowCell::default());
        Self {
            sequence: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            positions: core::array::from_fn(|_| AtomicU64::new(0)),
            in_flight: AtomicU64::new(0),
            forgotten: AtomicU64::new(0),
            rows: served.chain(ended).collect(),
            #[cfg(loom)]
            control: WriterControl::None,
        }
    }

    /// Loom only: the cell with a negative control's writer.
    #[cfg(loom)]
    #[doc(hidden)]
    #[must_use]
    pub fn with_control(control: WriterControl) -> Self {
        Self {
            control,
            ..Self::new()
        }
    }

    /// The rows that the cell has room for: 0 for a sender without a fan-out.
    #[must_use]
    pub fn room(&self) -> usize {
        self.rows.len()
    }

    /// The sender: publishes `applied`; rows stay as they are. Single writer
    /// only.
    pub fn publish(&self, applied: Applied) {
        self.publish_with(applied, || ());
    }

    /// Publishes `applied` with what `store_rows` stores.
    fn publish_with(&self, applied: Applied, store_rows: impl Fn()) {
        #[cfg(loom)]
        let control = self.control;
        #[cfg(not(loom))]
        let control_fields_first = false;
        #[cfg(loom)]
        let control_fields_first = control == WriterControl::FieldsBeforeSequence;
        let sequence = self.sequence.load(Ordering::Relaxed);
        if control_fields_first {
            self.store_fields(applied);
        }
        self.sequence
            .store(sequence.wrapping_add(1), Ordering::Relaxed);
        if !control_fields_first {
            fence(Ordering::Release);
            self.store_fields(applied);
        }
        #[cfg(not(loom))]
        let rows_inside = true;
        #[cfg(loom)]
        let rows_inside = control != WriterControl::RowsOutsideSequence;
        if rows_inside {
            store_rows();
        }
        #[cfg(not(loom))]
        let order = Ordering::Release;
        #[cfg(loom)]
        let order = if control == WriterControl::RelaxedRelease {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        self.sequence.store(sequence.wrapping_add(2), order);
        #[cfg(loom)]
        if control == WriterControl::InFlightOutsideSequence {
            self.in_flight.store(applied.in_flight, Ordering::Relaxed);
        }
        if !rows_inside {
            store_rows();
        }
    }

    fn store_fields(&self, applied: Applied) {
        for (cell, position) in self.positions.iter().zip(applied.positions) {
            cell.store(position, Ordering::Relaxed);
        }
        self.epoch.store(applied.epoch, Ordering::Relaxed);
        #[cfg(loom)]
        let inside = self.control != WriterControl::InFlightOutsideSequence;
        #[cfg(not(loom))]
        let inside = true;
        if inside {
            self.in_flight.store(applied.in_flight, Ordering::Relaxed);
        }
    }

    /// Test hook: leaves the sequence odd, as a writer stopped in the
    /// middle of a publication, so that readers keep seeing one in
    /// progress.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn stall_writer(&self) {
        let sequence = self.sequence.load(Ordering::Relaxed);
        if sequence.is_multiple_of(2) {
            self.sequence
                .store(sequence.wrapping_add(1), Ordering::Relaxed);
        }
    }

    /// The owner: one attempt to read a consistent publication; `None`
    /// while a publication is in progress or the read was torn, which the
    /// caller answers by trying again.
    #[must_use]
    pub fn try_read(&self) -> Option<Applied> {
        self.read_with(|| ()).ok().map(|(applied, ())| applied)
    }

    /// The owner: as [`Self::try_read`], with the rows of the same publication
    /// in `rows` and how many ended memberships had a row that is gone. The rows
    /// are only copied here and decoded when they are asked for, so that a read
    /// takes no longer than it has to. `rows` is empty after an error. Made with
    /// room for this cell, it does not allocate.
    ///
    /// # Errors
    ///
    /// [`Unread`]: why this attempt gave nothing.
    pub fn try_read_rows(&self, rows: &mut CopiedRows) -> Result<(Applied, u64), Unread> {
        let read = self.read_with(|| {
            rows.copy(&self.rows);
            self.forgotten.load(Ordering::Relaxed)
        });
        if read.is_err() {
            rows.clear();
        }
        read
    }

    /// One attempt to read a publication, with what `load_rows` loads.
    fn read_with<R>(&self, load_rows: impl FnOnce() -> R) -> Result<(Applied, R), Unread> {
        let first = self.sequence.load(Ordering::Acquire);
        if first % 2 == 1 {
            return Err(Unread::InProgress);
        }
        let epoch = self.epoch.load(Ordering::Relaxed);
        let positions = core::array::from_fn(|lane| {
            self.positions
                .get(lane)
                .map_or(0, |cell| cell.load(Ordering::Relaxed))
        });
        let in_flight = self.in_flight.load(Ordering::Relaxed);
        let rows = load_rows();
        fence(Ordering::Acquire);
        let second = self.sequence.load(Ordering::Relaxed);
        let applied = Applied {
            epoch,
            positions,
            in_flight,
        };
        if first == second {
            Ok((applied, rows))
        } else {
            Err(Unread::Changed)
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn a_new_cell_reads_nothing_applied() {
        let cell = AppliedEpoch::new();
        assert_eq!(
            cell.try_read(),
            Some(Applied {
                epoch: 0,
                positions: [0; LANES],
                in_flight: 0,
            })
        );
    }

    #[test]
    fn the_last_publication_is_read_whole() {
        let cell = AppliedEpoch::new();
        let first = Applied {
            epoch: 3,
            positions: [64, 0, 128, 0],
            in_flight: 2,
        };
        let second = Applied {
            epoch: 5,
            positions: [192, 32, 128, 0],
            in_flight: 0,
        };
        cell.publish(first);
        assert_eq!(cell.try_read(), Some(first));
        cell.publish(second);
        assert_eq!(cell.try_read(), Some(second));
    }

    #[test]
    fn an_odd_sequence_is_a_publication_in_progress() {
        let cell = AppliedEpoch::new();
        cell.sequence.store(1, Ordering::Relaxed);
        assert_eq!(cell.try_read(), None);
    }

    #[test]
    fn the_sequence_wraps() {
        let cell = AppliedEpoch::new();
        cell.sequence.store(u64::MAX - 1, Ordering::Relaxed);
        let applied = Applied {
            epoch: 7,
            positions: [1, 2, 3, 4],
            in_flight: 9,
        };
        cell.publish(applied);
        assert_eq!(cell.sequence.load(Ordering::Relaxed), 0);
        assert_eq!(cell.try_read(), Some(applied));
    }
}
