// SPDX-License-Identifier: Apache-2.0

//! The destinations of a manual publication between two of its incarnations
//! (`quantstratum-docs: karyos/adr/0151-a-guard-over-several-destinations.md`,
//! section 5): the next one serves what the sender served last, not the list of
//! the channel, and a quarantine that has not passed keeps its deadline.

use std::collections::VecDeque;
use std::net::SocketAddr;

use karyos_sys::applied_epoch::Memberships;

use super::super::{Outbound, OutboundError};
use super::Fanout;
use crate::embedded::StreamTerms;

/// A destination that is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Served {
    address: SocketAddr,
    /// Fixed at the creation of the publication (MD-11).
    required: bool,
    /// On a protected channel the receiver that it is bound to. None for one
    /// that was added at run time: it has no key, and gets none by its place.
    receiver_id: Option<u64>,
}

/// What the fan-out of a manual publication starts from: that of the first
/// incarnation from the list of the channel, that of a later one from what the
/// sender of the one before gave back. It can be empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestinationTable {
    served: Vec<Served>,
    /// The removed ones with the time of their removal: apart from those
    /// served, and with a limit of their own.
    quarantined: VecDeque<(SocketAddr, u64)>,
    /// The sender's count of quarantines it forgot, which goes on.
    quarantine_forgotten: u64,
    /// Whether an increment of the sender's counters did not apply.
    overflowed: bool,
}

impl DestinationTable {
    /// The list of a channel, `required` among it. The destinations of a
    /// protected one are bound to `receivers` in their order (karyos#649).
    pub(crate) fn listed(
        destinations: &[SocketAddr],
        required: &[SocketAddr],
        receivers: impl IntoIterator<Item = u64>,
    ) -> Self {
        let mut receivers = receivers.into_iter();
        Self {
            served: destinations
                .iter()
                .map(|address| Served {
                    address: *address,
                    required: required.contains(address),
                    receiver_id: receivers.next(),
                })
                .collect(),
            quarantined: VecDeque::new(),
            quarantine_forgotten: 0,
            overflowed: false,
        }
    }

    /// Each destination that is bound to a receiver, with that receiver.
    pub(crate) fn keyed(&self) -> Vec<(SocketAddr, u64)> {
        self.served
            .iter()
            .filter_map(|served| Some((served.address, served.receiver_id?)))
            .collect()
    }
}

impl<T: StreamTerms> Outbound<T> {
    /// The table of a manual publication whose sender gave it back, at `now`
    /// (control path, allocates); `None` without one.
    ///
    /// A removed destination that was not retired yet is retired here, by the
    /// same step as in the sender: it is served no more, its quarantine began
    /// at its removal, and one forgotten for want of room is counted.
    pub(crate) fn take_table(&mut self, now: u64) -> Option<DestinationTable> {
        if self.registration.is_some() {
            return None;
        }
        for target in &mut self.fanout.as_deref_mut()?.targets {
            target.reported |= target.removed.is_some();
        }
        self.retire_reported(now);
        let fanout = self.fanout.as_deref_mut()?;
        Some(DestinationTable {
            served: fanout
                .targets
                .iter()
                .map(|target| Served {
                    address: target.address,
                    required: target.required,
                    receiver_id: target.keyed,
                })
                .collect(),
            quarantined: std::mem::take(&mut fanout.quarantined),
            quarantine_forgotten: self.counters.quarantine_forgotten,
            overflowed: self.counters.overflowed,
        })
    }

    /// The fan-out of a manual publication over `table`, replacing the single
    /// destination it was built with (control path, before it is posted). An
    /// empty one waits for an addition.
    ///
    /// # Errors
    ///
    /// [`OutboundError::Routes`] for a destination named twice, more than
    /// `max_destinations`, an endpoint of unknown family (`ipv4` is `None`), or
    /// a destination of another family than the endpoint's: it could never open.
    pub(crate) fn set_table(
        &mut self,
        max_destinations: usize,
        table: &DestinationTable,
        ipv4: Option<bool>,
    ) -> Result<(), OutboundError> {
        // An authenticated publication is unicast single-path only
        // (ADR-0086 open point 6).
        // A gate is built over the destinations, never the other way round.
        if self.authenticated() || self.guard.is_some() {
            return Err(OutboundError::Routes);
        }
        let Some(ipv4) = ipv4 else {
            return Err(OutboundError::Routes);
        };
        let destinations: Vec<SocketAddr> =
            table.served.iter().map(|served| served.address).collect();
        let required: Vec<SocketAddr> = table
            .served
            .iter()
            .filter(|served| served.required)
            .map(|served| served.address)
            .collect();
        let distinct = destinations.iter().enumerate().all(|(at, address)| {
            !destinations
                .iter()
                .skip(at + 1)
                .any(|other| other == address)
        });
        if destinations.len() > max_destinations
            || !distinct
            || destinations.iter().any(|address| address.is_ipv4() != ipv4)
            || self.routed.is_some()
        {
            return Err(OutboundError::Routes);
        }
        let joins: Vec<u64> = self
            .readers
            .iter()
            .map(|reader| reader.position())
            .collect();
        let mut fanout = Fanout::new(
            max_destinations,
            &destinations,
            &required,
            self.drr,
            self.readers.len(),
            self.mtu,
            &joins,
            // Every destination shares the endpoint's address family, fixed
            // here: an addition of another family is `Unknown`, whatever is
            // left of the others.
            ipv4,
        )
        .ok_or(OutboundError::Lanes)?;
        // At most `max_destinations`, as the sender that kept them.
        fanout.quarantined.extend(&table.quarantined);
        self.counters.quarantine_forgotten = table.quarantine_forgotten;
        self.counters.overflowed |= table.overflowed;
        self.fanout = Some(Box::new(fanout));
        Ok(())
    }

    /// Gives a guarded manual publication the rows of its acknowledgement,
    /// whose cell is registered with the owner of the guard.
    pub(crate) fn set_rows(&mut self, rows: Memberships) {
        if let Some(fanout) = self.fanout.as_deref_mut() {
            fanout.rows = Some(rows);
        }
    }
}

#[cfg(test)]
mod tests;
