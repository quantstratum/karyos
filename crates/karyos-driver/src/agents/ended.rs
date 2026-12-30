// SPDX-License-Identifier: Apache-2.0

//! What an endpoint has proven of the work that was exposed on it (karyos#1758).
//!
//! A sender gives its half back before the endpoint is reset, and the backend can
//! still have the work then, so an absent half proves nothing. The endpoint table
//! tells here what the backend finished. Whoever has to know keeps a clone, which
//! outlives the table's entry, the half and the publication. No command and no event
//! carries it, so none can be lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use karyos_io::backend::BackendEpoch;
use karyos_io::lanes::routes::MAX_ROUTES;

/// The epochs of one endpoint in which nothing is left to submit: all of them before
/// the number that it holds. It says nothing of the others, and nothing of what the
/// device still sends. A closed queue proves its own work without it.
///
/// Only the endpoint table writes it, on the conductor's thread, and it only grows.
#[derive(Debug, Clone, Default)]
pub(crate) struct EndedBefore(Arc<AtomicU64>);

impl EndedBefore {
    /// The backend finished the reset of the endpoint in `epoch`. Told before the
    /// endpoint opens again, so whoever received the half of the next epoch finds it.
    pub(crate) fn reset(&self, epoch: BackendEpoch) {
        // No overflow: the epoch has 32 bits.
        self.0
            .store(u64::from(epoch.get().get()) + 1, Ordering::Release);
    }

    /// The backend finished the retirement of the endpoint, or the endpoint and what
    /// both halves gave back were dropped: no epoch has anything left to submit.
    pub(crate) fn gone(&self) {
        self.0.store(u64::MAX, Ordering::Release);
    }

    /// Whether the endpoint is gone, and nothing of any epoch is left to submit.
    fn is_gone(&self) -> bool {
        self.0.load(Ordering::Acquire) == u64::MAX
    }

    /// Whether nothing exposed in `epoch` is left to submit.
    pub(crate) fn proves(&self, epoch: BackendEpoch) -> bool {
        u64::from(epoch.get().get()) < self.0.load(Ordering::Acquire)
    }
}

/// The parts of the work of a guard sender: on each path its DATA, with the repairs
/// and the header-only frames, and its controls. The two can be of different epochs.
pub(crate) const PARTS: usize = 2 * MAX_ROUTES;

/// The part of the DATA of `path`.
pub(crate) const fn data_part(path: usize) -> usize {
    2 * path
}

/// The part of the controls of `path`.
pub(crate) const fn controls_part(path: usize) -> usize {
    2 * path + 1
}

/// How a guard sender of the network ended, for the driver that keeps it in the
/// acknowledgement. Only the sender agent writes it, after the last publication of the
/// gate's cell; it is never used for another sender.
#[derive(Debug, Default)]
pub(crate) struct SenderEnd {
    /// Per part, the newest epoch with work in flight at the end; 0 without any.
    epochs: [AtomicU32; PARTS],
    /// A bit for each part whose queues have closed since, and [`SEALED`].
    state: AtomicU64,
}

/// The end is told: the cell and the epochs do not change any more.
const SEALED: u64 = 1 << 63;

impl SenderEnd {
    /// The sender ended, with work of `parts` in flight. Once.
    pub(crate) fn seal(&self, parts: [Option<BackendEpoch>; PARTS]) {
        for (slot, epoch) in self.epochs.iter().zip(parts) {
            slot.store(
                epoch.map_or(0, |epoch| epoch.get().get()),
                Ordering::Relaxed,
            );
        }
        self.state.store(SEALED, Ordering::Release);
    }

    /// Every queue that had work of `part` is closed.
    pub(crate) fn queues_closed(&self, part: usize) {
        self.state.fetch_or(1 << part, Ordering::Release);
    }

    /// Whether the end was told. It is not when the agent failed or stopped first.
    pub(crate) fn sealed(&self) -> bool {
        self.state.load(Ordering::Acquire) & SEALED != 0
    }

    /// Whether nothing of the sender, which had `in_flight` at its end, is left to
    /// submit: each part by its closed queues or by its endpoint. Without a told end
    /// neither the count nor an epoch is known, so every endpoint has to be gone.
    pub(crate) fn proven(&self, in_flight: u64, endpoints: &[Option<EndedBefore>]) -> bool {
        let state = self.state.load(Ordering::Acquire);
        if state & SEALED == 0 {
            return !endpoints.is_empty()
                && endpoints
                    .iter()
                    .all(|ended| ended.as_ref().is_some_and(EndedBefore::is_gone));
        }
        if in_flight == 0 {
            return true;
        }
        let mut parts = 0;
        for (part, epoch) in self.epochs.iter().enumerate() {
            let Some(epoch) = std::num::NonZeroU32::new(epoch.load(Ordering::Relaxed)) else {
                continue;
            };
            parts += 1;
            let ended = endpoints.get(part / 2).and_then(Option::as_ref);
            let over = state & (1 << part) != 0
                || ended.is_some_and(|ended| ended.proves(BackendEpoch::new(epoch)));
            if !over {
                return false;
            }
        }
        // Work that no part names is not proven by anything.
        parts > 0
    }
}
