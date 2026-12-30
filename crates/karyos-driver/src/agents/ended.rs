// SPDX-License-Identifier: Apache-2.0

//! What an endpoint has proven of the work that was exposed on it (karyos#1758).
//!
//! A sender gives its half back before the endpoint is reset, and the backend can
//! still have the work then, so an absent half proves nothing. The endpoint table
//! tells here what the backend finished. Whoever has to know keeps a clone, which
//! outlives the table's entry, the half and the publication. No command and no event
//! carries it, so none can be lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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
/// acknowledgement. Only the sender agent writes it; it is never used for another
/// sender. The orders are those of [`karyos_sys::sender_end`].
#[derive(Debug, Default)]
pub(crate) struct SenderEnd(karyos_sys::sender_end::SenderEnd<PARTS>);

impl SenderEnd {
    /// The sender ended, once: `publish_last` publishes the cell of its gate for the
    /// last time, with work of `parts` in flight, each in its epoch.
    pub(crate) fn tell(&self, parts: [Option<BackendEpoch>; PARTS], publish_last: impl FnOnce()) {
        let epochs = parts.map(|epoch| epoch.map(BackendEpoch::get));
        self.0.tell(epochs, publish_last);
    }

    /// Every queue that had work of `part` is closed.
    pub(crate) fn queues_closed(&self, part: usize) {
        self.0.part_closed(part);
    }

    /// Whether the end was told. It is not when the agent failed or stopped first.
    pub(crate) fn told(&self) -> bool {
        self.0.told()
    }

    /// Whether nothing of the sender, whose gate never runs again, is left to submit:
    /// each part by its closed queues or by its endpoint. `in_flight` reads its cell,
    /// `None` when that cannot be read, which proves nothing. Without a told end
    /// neither the count nor an epoch is known, so every endpoint has to be gone.
    pub(crate) fn proven(
        &self,
        in_flight: impl Fn() -> Option<u64>,
        endpoints: &[Option<EndedBefore>],
    ) -> bool {
        let Some((end, in_flight)) = self.0.read(&in_flight) else {
            return in_flight().is_some()
                && !endpoints.is_empty()
                && endpoints
                    .iter()
                    .all(|ended| ended.as_ref().is_some_and(EndedBefore::is_gone));
        };
        in_flight.is_some_and(|in_flight| {
            end.settled(in_flight, |part, epoch| {
                let ended = endpoints.get(part / 2).and_then(Option::as_ref);
                ended.is_some_and(|ended| ended.proves(BackendEpoch::new(epoch)))
            })
        })
    }
}
