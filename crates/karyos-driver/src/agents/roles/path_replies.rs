// SPDX-License-Identifier: Apache-2.0

//! The receiver tells the conductor whether the declared paths have replies to their
//! RTTM REQUESTs (ADR-0158 decision 8). It is for the operator alone: nothing here
//! changes what a path sends or takes.

use std::sync::Arc;

use karyos_sys::host_clock::age_ns;

use super::ReceiverRole;
use crate::agents::EndpointId;
use crate::agents::path_health::{Heard, PathCells};
use crate::embedded::StreamTerms;

/// How often the conductor is told: 100 ms.
const INTERVAL: u64 = 100_000_000;

/// A declared path of a subscription.
#[derive(Debug)]
pub(super) struct Declared {
    /// Its receive endpoint and stream.
    pub(super) of: (EndpointId, i32),
    cells: Arc<PathCells>,
    /// It has no control endpoint, and does not use its receive endpoint for that.
    pub(super) waits: bool,
    /// What its images have, while they are gone through.
    heard: Heard,
}

impl Declared {
    pub(super) fn new(of: (EndpointId, i32), cells: Arc<PathCells>) -> Self {
        Self {
            of,
            cells,
            waits: false,
            heard: Heard::default(),
        }
    }
}

impl<T: StreamTerms> ReceiverRole<T> {
    /// Whether `of`, a receive endpoint and a stream, is a declared path.
    pub(super) fn is_declared(&self, of: (EndpointId, i32)) -> bool {
        self.declared.iter().any(|held| held.of == of)
    }

    /// Loses every RTTM REPLY from now on, or none (tests).
    #[cfg(test)]
    pub(crate) fn lose_replies(&mut self, lose: bool) {
        self.lose_replies = lose;
    }

    /// Whether the declared path `of` begins no exchange before it has a control
    /// endpoint (tests).
    #[cfg(test)]
    pub(crate) fn waits_for_control(&self, of: (EndpointId, i32)) -> bool {
        let waits = super::control_source::Waiting::Next;
        self.declared.iter().any(|held| held.of == of && held.waits)
            || self.solicit_from.iter().any(|(endpoint, stream, from)| {
                (*endpoint, *stream) == of && self.failed_controls.contains(&(*from, waits))
            })
    }

    /// The control endpoint of the next exchange of the declared path `of` (tests).
    #[cfg(test)]
    pub(crate) fn control_of(&self, of: (EndpointId, i32)) -> Option<EndpointId> {
        let mut named = self.solicit_from.iter();
        let held = named.find(|(endpoint, stream, _)| (*endpoint, *stream) == of);
        held.map(|(.., from)| *from)
    }

    /// How many control endpoints it knows as failed and not replaced (tests).
    #[cfg(test)]
    pub(crate) const fn failed_controls(&self) -> usize {
        self.failed_controls.len()
    }

    /// Tells the conductor nothing more: a test does it (tests).
    #[cfg(test)]
    pub(crate) fn stop_telling(&mut self) {
        self.replies_told = u64::MAX;
    }

    /// What the conductor reads of the declared path `of` (tests).
    #[cfg(test)]
    pub(crate) fn told_of(&self, of: (EndpointId, i32)) -> crate::agents::path_health::PathRead {
        let mut declared = self.declared.iter();
        declared.find(|held| held.of == of).unwrap().cells.read()
    }

    /// Tells of each declared path what the images that are bound there have at `now`,
    /// at most every [`INTERVAL`]. Nothing allocates.
    pub(super) fn tell_replies(&mut self, now: u64) {
        if self.declared.is_empty() || age_ns(now, self.replies_told) < INTERVAL {
            return;
        }
        self.replies_told = now;
        for image in &self.images {
            for (path, probe) in image.probes.iter().enumerate() {
                let Some(key) = self.sessions.paths().key(image.slot, path) else {
                    continue;
                };
                let of = (key.endpoint, key.alias.stream_id);
                if let Some(declared) = self.declared.iter_mut().find(|it| it.of == of) {
                    let on_receive = image.route(&key, path) == key.endpoint;
                    declared.heard.add(probe.replies, on_receive);
                }
            }
        }
        let liveness = self.liveness_timeout;
        for declared in &mut self.declared {
            let heard = std::mem::take(&mut declared.heard);
            let silent = |oldest| age_ns(now, oldest) >= liveness;
            declared.cells.tell(&heard, silent);
        }
    }
}
