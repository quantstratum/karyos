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

    /// Whether nothing exposed in `epoch` is left to submit.
    pub(crate) fn proves(&self, epoch: BackendEpoch) -> bool {
        u64::from(epoch.get().get()) < self.0.load(Ordering::Acquire)
    }
}
