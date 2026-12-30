// SPDX-License-Identifier: Apache-2.0

//! The end of a guard sender (karyos#1758).
//!
//! A publication that is removed can leave work with the backend: DATA, repairs and
//! header-only frames in the queues that go to the close lists, and controls in the
//! control routes of its endpoints. Its guard's close waits for it. So the sender
//! writes down once what is in flight, by path and epoch, publishes the gate's cell
//! for the last time and tells the end ([`SenderEnd`]). Later it tells of each part
//! that all its queues have closed.
//!
//! It tells that only when it knows every queue of the part. Work whose queue it lost,
//! by a full list, a failed close or a half that is away, is proven by the endpoint
//! alone, which has to be reset or retired. A reset is asked for when a queue of a part
//! did not close, never because a removal began.

use std::sync::Arc;

use karyos_io::backend::BackendEpoch;
use karyos_io::lanes::routes::MAX_ROUTES;

use super::super::EndpointId;
use super::super::data::{Opened, Outbound};
use super::super::ended::{PARTS, SenderEnd, controls_part, data_part};
use super::SenderRole;
use crate::embedded::StreamTerms;

/// One part of the work of a sender that ended, whose queues are all known.
#[derive(Debug)]
pub(super) struct Ending {
    /// The guard sender.
    sender: u64,
    endpoint: EndpointId,
    epoch: BackendEpoch,
    /// Whether it is the part of the controls there.
    controls: bool,
    /// The number of the part.
    part: usize,
    end: Arc<SenderEnd>,
}

impl Ending {
    /// Whether `opened` has queues of this part.
    fn has(&self, opened: &Opened) -> bool {
        !self.controls
            && opened.sender == Some(self.sender)
            && (opened.endpoint, opened.epoch) == (self.endpoint, self.epoch)
    }
}

impl<T: StreamTerms> SenderRole<T> {
    /// The gate of `outbound`, which was removed, ends: its queues are in the close
    /// list, and nothing of it is exposed any more.
    pub(super) fn end_guard(&mut self, outbound: &mut Outbound<T>) {
        let Some((sender, end)) = outbound.guard_end() else {
            return;
        };
        let mut endpoints = [None; MAX_ROUTES];
        for (slot, endpoint) in endpoints.iter_mut().zip(outbound.route_endpoints()) {
            *slot = Some(endpoint);
        }
        let mut parts = [None; PARTS];
        let mut known = [false; PARTS];
        for (path, endpoint) in endpoints.into_iter().enumerate() {
            let Some(endpoint) = endpoint else {
                break;
            };
            self.tell_doubt_with(outbound, endpoint);
            let Some(gate) = outbound.guard_gate() else {
                break;
            };
            if let Some(slot) = parts.get_mut(controls_part(path)) {
                *slot = gate.controls_epoch(path);
            }
            if let Some(known) = known.get_mut(controls_part(path)) {
                *known = true;
            }
            if !gate.data_in_flight(path) {
                continue;
            }
            // The newest epoch with queues there. What was exposed in an earlier one is
            // over: the half of a later epoch comes only after the reset, so nothing of
            // it holds this part back, nor do its queues.
            let mut newest: Option<BackendEpoch> = None;
            outbound.opened_resources(|opened| {
                if opened.endpoint == endpoint {
                    newest = newest.max(Some(opened.epoch));
                }
            });
            let named = newest.is_some_and(|epoch| self.names_all(outbound, endpoint, epoch));
            if let Some(epoch) = newest.filter(|_| !named) {
                self.note_close_failure(endpoint, epoch);
                self.limit_refused(endpoint, epoch);
            }
            if let Some(slot) = parts.get_mut(data_part(path)) {
                // Without an epoch only the end of the endpoint proves it.
                *slot = newest.or(Some(BackendEpoch::new(std::num::NonZeroU32::MAX)));
            }
            if let Some(known) = known.get_mut(data_part(path)) {
                *known = named;
            }
        }
        outbound.publish_end();
        end.seal(parts);
        for (part, (epoch, known)) in parts.into_iter().zip(known).enumerate() {
            let endpoint = endpoints.get(part / 2).copied().flatten();
            let (Some(epoch), Some(endpoint), true) = (epoch, endpoint, known) else {
                continue;
            };
            // Without room the endpoint alone proves it.
            if self.ending.len() < self.ending.capacity() {
                self.ending.push(Ending {
                    sender,
                    endpoint,
                    epoch,
                    controls: part == controls_part(part / 2),
                    part,
                    end: Arc::clone(&end),
                });
            }
        }
    }

    /// Whether the close lists have every queue of `outbound` on `endpoint` that was
    /// opened in `epoch`, those of the destinations that left it included.
    fn names_all(&self, outbound: &Outbound<T>, endpoint: EndpointId, epoch: BackendEpoch) -> bool {
        let sender = outbound.guard_sender();
        let listed = |route| {
            let again = self.closing_again.iter().map(|(opened, _)| opened);
            let mut lists = self.closing.iter().chain(again);
            lists.any(|held| (held.sender, held.endpoint, held.route) == (sender, endpoint, route))
        };
        let mut all = true;
        outbound.opened_resources(|opened| {
            let here = (opened.endpoint, opened.epoch) == (endpoint, epoch);
            all &= !here || listed(opened.route);
        });
        all && outbound
            .guard_gate()
            .is_none_or(|gate| gate.departed_named(|route| route.epoch() < epoch || listed(route)))
    }

    /// Tells `outbound`, which is not among the publications any more, and those which
    /// of their controls may have left on `endpoint`, if that changed.
    fn tell_doubt_with(&mut self, outbound: &mut Outbound<T>, endpoint: EndpointId) {
        let mut slots = self.routes.iter_mut();
        let Some(slot) = slots.find(|slot| slot.endpoint == Some(endpoint)) else {
            return;
        };
        let Some(epoch) = slot.routes.take_doubt() else {
            return;
        };
        let others = self.publications.iter_mut().map(|other| &mut **other);
        for told in others.chain(std::iter::once(outbound)) {
            let count = slot.routes.in_doubt(told.alias());
            told.controls_uncertain(endpoint, count, epoch);
        }
    }

    /// `opened` is in no close list any more. If all its queues closed, the gates of its
    /// endpoint learn it, also when its route did not go. If not, its part is proven by
    /// the endpoint alone, whose reset is asked for after a close that `failed`.
    pub(super) fn left_the_lists(&mut self, opened: &Opened, failed: bool) {
        if opened.queues.iter().all(Option::is_none) {
            self.route_closed(opened);
            return;
        }
        let before = self.ending.len();
        self.ending.retain(|ending| !ending.has(opened));
        let waited = self.ending.len() < before
            || self.publications.iter().any(|outbound| {
                let gate = outbound.guard_gate();
                outbound.serves(opened.endpoint)
                    && gate.is_some_and(|gate| gate.departed_on(opened.route))
            });
        if failed && waited {
            self.limit_refused(opened.endpoint, opened.epoch);
        }
    }

    /// Tells the end of each part whose queues have all closed.
    pub(super) fn tell_closed_ends(&mut self) {
        let mut index = 0;
        while let Some(ending) = self.ending.get(index) {
            let open = if ending.controls {
                let mut slots = self.routes.iter();
                slots
                    .find(|slot| slot.endpoint == Some(ending.endpoint))
                    .and_then(|slot| slot.routes.ended_in_doubt(ending.sender, ending.epoch))
            } else {
                let again = self.closing_again.iter().map(|(opened, _)| opened);
                Some(
                    self.closing
                        .iter()
                        .chain(again)
                        .any(|held| ending.has(held)),
                )
            };
            match open {
                Some(true) => {
                    index += 1;
                    continue;
                }
                Some(false) => ending.end.queues_closed(ending.part),
                // The control routes are of another epoch: the endpoint tells.
                None => {}
            }
            self.ending.swap_remove(index);
        }
    }
}
