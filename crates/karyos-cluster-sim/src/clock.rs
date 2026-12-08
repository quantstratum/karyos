// SPDX-License-Identifier: Apache-2.0

//! Virtual time: the run's base clock, advanced only by the scheduler.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A clock whose time only the simulator advances. Clones share it.
///
/// The base clock of a [`crate::cluster::ClusterSim`] run. The unpublished
/// `karyos-sim` has its own `SimClock` for its single-driver simulator,
/// which also implements the driver's `MonotonicClock`: this crate does
/// not, since it has no driver and does not depend on `karyos-driver`.
#[derive(Debug, Clone, Default)]
pub struct SimClock {
    now: Arc<AtomicU64>,
}

impl SimClock {
    /// The current virtual time.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }

    /// Advances virtual time by `by`, saturating.
    pub fn advance(&self, by: u64) {
        let now = self.get().saturating_add(by);
        self.now.store(now, Ordering::Relaxed);
    }
}
