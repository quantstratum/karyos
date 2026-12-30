// SPDX-License-Identifier: Apache-2.0

//! The senders of the guards, live and ended (karyos#1758).
//!
//! A sender that ended stays in the acknowledgement of the newest close that
//! concerned it. Until its work is **settled**, that is until nothing that it
//! exposed is left to submit, no close that concerns it is effective.
//!
//! - One of the host settles only by its own cell: the close applied and nothing in
//!   flight. The host can still publish there.
//! - One of the network settles by what its agent told at its end and what its
//!   endpoints prove ([`Proof`]). A told end counts at once, also before the event of
//!   the removal, which never comes when the other agent has failed.
//!
//! Only a new close of the same guard replaces the answer: what is settled goes, and
//! what is not passes on to the new close. Settled senders are apart from the others,
//! so they never take the room of a new one.

use std::sync::Arc;

use karyos_sys::applied_epoch::{Applied, AppliedEpoch};

use super::{AckCounts, GuardSenderId, read};
use crate::agents::ended::{EndedBefore, SenderEnd};
use crate::error::DriverError;
use crate::guards::{GuardHandle, Guards};

/// What says that the work of a network sender is over.
#[derive(Debug)]
pub(crate) struct Proof {
    /// What its agent tells of its end.
    pub(crate) end: Arc<SenderEnd>,
    /// What the endpoint of each of its paths proves, in their order. Kept from the
    /// start: the network can have forgotten the endpoint by the end.
    pub(crate) endpoints: Vec<Option<EndedBefore>>,
}

#[derive(Debug)]
pub(super) struct Entry {
    pub(super) id: GuardSenderId,
    pub(super) guard: GuardHandle,
    /// The guard's place in [`GuardSenders::guards`].
    slot: usize,
    /// The guard's epoch when the sender registered: a close at or before
    /// it is none of this sender's concern.
    pub(super) registered: u64,
    /// The newest close that concerns it; 0 before any.
    close: u64,
    pub(super) cell: Arc<AppliedEpoch>,
    /// Of a network sender only.
    proof: Option<Box<Proof>>,
    /// Its gate never runs again.
    ended: bool,
}

impl Entry {
    /// Whether this sender ended and its work is settled. A cell that cannot be read
    /// says nothing.
    fn over(&self) -> bool {
        match &self.proof {
            None => {
                let applied = |last: Applied| last.epoch >= self.close && last.in_flight == 0;
                self.ended && read(&self.cell).is_some_and(applied)
            }
            Some(proof) => {
                let in_flight = || read(&self.cell).map(|last| last.in_flight);
                (self.ended || proof.end.told()) && proof.end.proven(in_flight, &proof.endpoints)
            }
        }
    }

    /// The work in flight that its cell, read by `read` with what else it reads, says of
    /// the close at `epoch`; `None` while that is not applied. The 0 of a network gate
    /// that stopped without its last publication is not to be trusted.
    pub(super) fn in_flight<R>(
        &self,
        epoch: u64,
        read: impl FnOnce() -> Option<(Applied, R)>,
    ) -> Option<(Applied, R)> {
        // Before the cell: what is read after a told end is the last publication.
        let told = self.proof.as_ref().is_none_or(|proof| proof.end.told());
        let cut = self.ended && !told;
        read().filter(|(last, _)| last.epoch >= epoch && (last.in_flight > 0 || !cut))
    }

    fn read_in_flight(&self, epoch: u64) -> Option<u64> {
        let last = self.in_flight(epoch, || read(&self.cell).map(|last| (last, ())));
        last.map(|(last, ())| last.in_flight)
    }
}

/// What is kept for each guard.
#[derive(Debug)]
struct Tally {
    guard: GuardHandle,
    /// Its newest close seen; 0 before any.
    close: u64,
    /// Whether that close is in effect.
    closed: bool,
    /// Its settled senders.
    settled: u64,
    /// The senders of that close, of the last [`GuardSenders::count`].
    counts: AckCounts,
}

/// The senders of the guards. The room for the entries is reserved at the start; the
/// cell and the proof of a sender come with it.
#[derive(Debug)]
pub(crate) struct GuardSenders {
    /// The most live ones. As many again can have ended without being settled.
    max: usize,
    /// Those live or not settled, in registration order.
    active: Vec<Entry>,
    /// Those settled that the newest close of their guard concerned: for each guard
    /// at most as many as `active` holds.
    settled: Vec<Entry>,
    /// In the order of the guards, which are never removed.
    guards: Vec<Tally>,
    next: u64,
}

impl GuardSenders {
    /// Room for `max` live senders over `guards` guards.
    ///
    /// # Errors
    ///
    /// [`DriverError::InvalidConfig`] when there is no memory for as many.
    pub(crate) fn new(max: usize, guards: usize) -> Result<Self, DriverError> {
        fn reserved<E>(room: Option<usize>) -> Result<Vec<E>, DriverError> {
            let mut list = Vec::new();
            room.and_then(|room| list.try_reserve_exact(room).ok())
                .ok_or(DriverError::InvalidConfig)?;
            Ok(list)
        }
        let active = max.checked_mul(2);
        Ok(Self {
            max,
            active: reserved(active)?,
            settled: reserved(active.and_then(|active| active.checked_mul(guards)))?,
            guards: reserved(Some(guards))?,
            next: 1,
        })
    }

    /// Takes in the closes since the last call, and what settled. Every use of the
    /// senders begins with it.
    pub(crate) fn refresh(&mut self, guards: &Guards) {
        for (slot, (guard, close, closed)) in guards.last_closes().enumerate() {
            if self.guards.get(slot).is_none() {
                self.guards.push(Tally {
                    guard,
                    close: 0,
                    closed,
                    settled: 0,
                    counts: AckCounts::default(),
                });
            }
            let Some(tally) = self.guards.get_mut(slot) else {
                continue;
            };
            tally.closed = closed;
            if close <= tally.close {
                continue;
            }
            tally.close = close;
            tally.settled = 0;
            self.settled.retain(|entry| entry.slot != slot);
            let concerned = self.active.iter_mut();
            for entry in concerned.filter(|entry| entry.slot == slot && entry.registered < close) {
                entry.close = close;
            }
        }
        self.settle(Entry::over);
    }

    /// The work of each active sender that is `over` is settled: it stays for the close
    /// that concerned it, if one did.
    fn settle(&mut self, over: impl Fn(&Entry) -> bool) {
        let settled = self.active.extract_if(.., |entry| over(entry));
        for entry in settled.filter(|entry| entry.close > 0) {
            if let Some(tally) = self.guards.get_mut(entry.slot) {
                // No more than the entries.
                tally.settled = tally.settled.saturating_add(1);
            }
            self.settled.push(entry);
        }
    }

    /// Adds a live sender of `guard`, registered at its epoch `registered`, whose gate
    /// writes `cell`.
    pub(super) fn register(
        &mut self,
        driver: u64,
        (guard, registered): (GuardHandle, u64),
        cell: Arc<AppliedEpoch>,
    ) -> Result<GuardSenderId, DriverError> {
        let live = self.active.iter().filter(|entry| !entry.ended).count();
        // Twice `max` did not overflow at the start.
        if live >= self.max || self.active.len() >= self.max.saturating_mul(2) {
            return Err(DriverError::TooManyGuardSenders);
        }
        let slot = self.guards.iter().position(|tally| tally.guard == guard);
        let slot = slot.ok_or(DriverError::UnknownGuard)?;
        let next = self.next.checked_add(1);
        let next = next.ok_or(DriverError::GuardSenderIdsExhausted)?;
        let id = GuardSenderId {
            driver,
            id: self.next,
        };
        self.next = next;
        self.active.push(Entry {
            id,
            guard,
            slot,
            registered,
            close: 0,
            cell,
            proof: None,
            ended: false,
        });
        Ok(id)
    }

    /// The sender `id` is of the network, and `proof` settles it.
    pub(crate) fn prove(&mut self, id: GuardSenderId, proof: Proof) {
        if let Some(entry) = self.active.iter_mut().find(|entry| entry.id == id) {
            entry.proof = Some(Box::new(proof));
        }
    }

    /// The sender `id` was never posted: it leaves without a trace.
    pub(crate) fn forget(&mut self, id: GuardSenderId) {
        self.active.retain(|entry| entry.id != id);
    }

    /// The live sender `id`, of the network or not, ended. One whose gate never `ran`
    /// exposed nothing: it is settled. Returns its guard.
    pub(super) fn end(
        &mut self,
        id: GuardSenderId,
        network: bool,
        ran: bool,
    ) -> Option<GuardHandle> {
        let entry = self
            .active
            .iter_mut()
            .find(|entry| entry.id == id && !entry.ended && entry.proof.is_some() == network)?;
        entry.ended = true;
        let guard = entry.guard;
        if !ran {
            self.settle(|entry| entry.id == id);
        }
        Some(guard)
    }

    /// Whether `id` was registered here and is not active any more: it settled, for a
    /// sender of the network also before its removal was known.
    pub(super) fn left(&self, id: GuardSenderId) -> bool {
        id.id < self.next && self.active.iter().all(|entry| entry.id != id)
    }

    /// Whether the agent told the end of the active `sender` (tests).
    #[cfg(test)]
    pub(crate) fn end_told(&self, sender: u64) -> bool {
        let mut active = self.active.iter().filter(|entry| entry.id.id == sender);
        active.any(|entry| entry.proof.as_ref().is_some_and(|proof| proof.end.told()))
    }

    /// The senders that the close of `guard` at `epoch` concerned, in registration
    /// order, each with whether it is settled.
    pub(super) fn concerned(&self, guard: GuardHandle, epoch: u64) -> Vec<(&Entry, bool)> {
        let active = self.active.iter().map(|entry| (entry, false));
        let settled = self.settled.iter().map(|entry| (entry, true));
        let mut concerned: Vec<_> = active
            .chain(settled)
            .filter(|(entry, _)| entry.guard == guard && entry.registered < epoch)
            .collect();
        concerned.sort_unstable_by_key(|(entry, _)| entry.id.id);
        concerned
    }

    /// The active senders of `guard` registered before its close at `epoch`, each with
    /// whether it ended.
    pub(crate) fn registered_before(&self, guard: GuardHandle, epoch: u64) -> Vec<(u64, bool)> {
        self.active
            .iter()
            .filter(|entry| entry.guard == guard && entry.registered < epoch)
            .map(|entry| (entry.id.id, entry.ended))
            .collect()
    }

    /// Whether the close at `epoch`, which concerned `sender`, is effective there. One
    /// that is not active any more is settled.
    pub(crate) fn effective(&self, sender: u64, epoch: u64) -> bool {
        let mut active = self.active.iter();
        active
            .find(|entry| entry.id.id == sender)
            .is_none_or(|entry| entry.read_in_flight(epoch) == Some(0))
    }

    /// Counts the senders of every close in effect, in one pass over the active ones
    /// and without allocating (M4b).
    pub(super) fn count(&mut self) {
        for tally in &mut self.guards {
            tally.counts = AckCounts {
                applied: tally.settled,
                ..AckCounts::default()
            };
        }
        for entry in self.active.iter().filter(|entry| entry.close > 0) {
            let tally = self.guards.get_mut(entry.slot);
            let Some(tally) = tally.filter(|tally| tally.closed) else {
                continue;
            };
            let slot = match entry.read_in_flight(entry.close) {
                Some(0) => &mut tally.counts.applied,
                Some(_) => &mut tally.counts.in_flight,
                None => &mut tally.counts.pending,
            };
            // No more than the entries.
            *slot = slot.saturating_add(1);
        }
    }

    /// What [`GuardSenders::count`] counted for the guard at `slot`, as
    /// [`EmbeddedDriver::close_guard_ack`] reports it, `overdue` past the timeout.
    ///
    /// [`EmbeddedDriver::close_guard_ack`]: crate::EmbeddedDriver::close_guard_ack
    pub(super) fn counts(&self, slot: usize, overdue: bool) -> AckCounts {
        let mut counts = self
            .guards
            .get(slot)
            .map_or_else(AckCounts::default, |tally| tally.counts);
        if overdue {
            counts.overdue = std::mem::take(&mut counts.pending);
        }
        counts
    }
}
