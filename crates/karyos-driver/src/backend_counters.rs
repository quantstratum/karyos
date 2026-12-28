// SPDX-License-Identifier: Apache-2.0

//! The counters that a network backend names, in the CnC (`quantstratum-docs:
//! karyos/adr/0148-a-backend-names-its-counters-and-the-conductor-reads-them.md`;
//! R-CORE-5, karyos#1688).
//!
//! The backend is asked for its names while the driver is built, before an
//! agent starts, and a set that it may not have is refused. The conductor
//! allocates a cell for each and is their only writer: it asks the backend for
//! the values when the positions are due, before their pass, and once more when
//! the network closes. Then it frees the cells.

use karyos_io::backend::driver::{Backend, BackendCounterKind, check_backend_counters};
use karyos_sys::counters::{Counter, CounterKeys, TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE};

use crate::counters::{DriverCounters, Event};
use crate::error::DriverError;

/// The type id of the cells of this kind, by which a tool knows them. The
/// contract does not have it: a backend never needs it. `None` for a kind that
/// has no id here yet, which no counter has today.
const fn type_id(kind: BackendCounterKind) -> Option<u64> {
    match kind {
        BackendCounterKind::Event => Some(TYPE_BACKEND_EVENT),
        BackendCounterKind::Gauge => Some(TYPE_BACKEND_GAUGE),
        _ => None,
    }
}

/// The cells of a backend's counters, with their values.
#[derive(Debug)]
pub(crate) struct BackendCells {
    /// In the order of the backend. One that the region had no room for is
    /// `None`, so that no other one moves.
    cells: Vec<Option<Counter>>,
    /// What the backend writes: it finds the values of the last read.
    values: Vec<u64>,
    /// What the cells hold.
    stored: Vec<u64>,
}

impl BackendCells {
    /// Asks `backend` for its counters and allocates a cell for each (control
    /// path). One without room, or of a kind without a type id, is counted in
    /// `counters unavailable`.
    ///
    /// # Errors
    ///
    /// [`DriverError::BackendCounters`] for a set that a backend may not have;
    /// nothing is allocated then.
    pub(crate) fn allocate<B: Backend>(
        backend: &B,
        counters: &mut DriverCounters,
    ) -> Result<Self, DriverError> {
        let named = backend.backend_counters();
        check_backend_counters(&named).map_err(DriverError::BackendCounters)?;
        let cells: Vec<_> = named
            .iter()
            .map(|counter| {
                let Some(type_id) = type_id(counter.kind()) else {
                    counters.add(Event::CountersUnavailable, 1);
                    return None;
                };
                counters.allocate_keyed(type_id, counter.name(), CounterKeys::DRIVER)
            })
            .collect();
        Ok(Self {
            values: vec![0; cells.len()],
            stored: vec![0; cells.len()],
            cells,
        })
    }

    /// Has `read` write the values and stores those that changed. Without
    /// counters it is not called. Allocates nothing.
    pub(crate) fn read(&mut self, read: impl FnOnce(&mut [u64])) {
        if self.values.is_empty() {
            return;
        }
        read(&mut self.values);
        let cells = self.cells.iter().zip(&self.values).zip(&mut self.stored);
        for ((cell, value), stored) in cells {
            if value != stored {
                *stored = *value;
                if let Some(cell) = cell {
                    cell.set(*value);
                }
            }
        }
    }

    /// The cells, for the conductor to free. Nothing is read any more.
    pub(crate) fn take(&mut self) -> impl Iterator<Item = Counter> + use<> {
        self.values.clear();
        self.stored.clear();
        core::mem::take(&mut self.cells).into_iter().flatten()
    }
}
