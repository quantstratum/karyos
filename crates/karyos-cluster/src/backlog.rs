// SPDX-License-Identifier: Apache-2.0

//! What a host's leader takes while its container is behind (ADR-0152
//! section 5, karyos#1717): a client's request only while the entries that
//! wait to apply, and the requests that wait for an outcome, stay within
//! this server's own limits.
//!
//! **The tail** is every entry after the last one applied, committed or
//! not, written or not: a new leader counts all that it inherits. Its own
//! entries of this leadership that wait are left out: the
//! one that opens its term, one with the session bounds and one firing for
//! each timer slot, so never more than the slots and two.
//!
//! **Firings.** A timer has at most one firing that waits, whatever its
//! deadlines, and all timers together at most as many as there are slots:
//! the firing of a timer that was cancelled keeps its place until its entry
//! applies. A place always comes back, since each belongs to an entry of the
//! log. The timers that are due go in the order in which they became due:
//! one that schedules itself again goes behind those that wait already.

use std::collections::VecDeque;

use crate::driver::Limit;
use crate::log::FRAME_HEADER_LEN;
use crate::peer_codec::MAX_ENTRY_PAYLOAD;
use crate::service::{ContainerConfig, CoreRefused, Propose};

/// Which limit refused a client's request. Nothing was proposed, and the
/// client may try again. One case does not end by waiting: a leader whose log
/// has no index left answers [`Limit::Queue`] each time, since the message
/// between servers has no code of its own for it. That server's
/// [`PersistentNode::exhausted`](crate::persistent::PersistentNode::exhausted)
/// says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pressure {
    /// One of the core's.
    Core(Limit),
    /// [`BacklogLimits::unapplied_entries`].
    UnappliedEntries,
    /// [`BacklogLimits::unapplied_bytes`].
    UnappliedBytes,
    /// [`BacklogLimits::open_requests`].
    OpenRequests,
    /// The output of a server that does not lead: it has no room to forward
    /// the message ([`crate::output`]).
    Output,
}

/// How much a server takes as a leader before its container has applied it:
/// its own limits, which the others need not share.
///
/// They hold for clients. The leader's own entries take no place here, but
/// they need one in the core's queue ([`Limits::queue`]) like any entry, and
/// none is kept for them: clients that keep that queue full can hold up the
/// firing of a timer for as long as they do. A place of its own for a firing
/// would leave clients none in a queue of one.
///
/// [`Limits::queue`]: crate::driver::Limits::queue
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacklogLimits {
    /// The entries that wait to apply, at most: 1 or more.
    pub unapplied_entries: u64,
    /// The bytes of their frames in the log, at most:
    /// [`LEAST_UNAPPLIED_BYTES`] or more.
    pub unapplied_bytes: u64,
    /// The requests and registrations that wait for an outcome, at most: 1
    /// or more. Each copy counts, also one that a follower forwarded.
    pub open_requests: usize,
}

/// The least [`BacklogLimits::unapplied_bytes`]: the frame of the longest entry.
pub const LEAST_UNAPPLIED_BYTES: u64 = FRAME_HEADER_LEN + MAX_ENTRY_PAYLOAD as u64;

/// Why a server cannot have [`BacklogLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BacklogError {
    /// A limit under which the longest request could never enter.
    #[error("the limit {limit:?} is below {least}")]
    Below {
        /// The limit.
        limit: Pressure,
        /// Its least value.
        least: u64,
    },
    /// The memory for the requests that wait, or for the timers' firings,
    /// cannot be reserved.
    #[error("the memory for the open requests cannot be reserved")]
    Memory,
}

impl BacklogLimits {
    /// 4,096 entries and 16 MiB, and every session of `container` with its
    /// window full.
    #[must_use]
    pub fn of(container: &ContainerConfig) -> Self {
        let dedup = container.dedup;
        let open = u64::from(dedup.sessions).saturating_mul(u64::from(dedup.window));
        Self {
            unapplied_entries: 4_096,
            unapplied_bytes: 16 << 20,
            open_requests: usize::try_from(open).unwrap_or(usize::MAX),
        }
    }

    pub(crate) fn check(&self) -> Result<(), BacklogError> {
        let open = u64::try_from(self.open_requests).unwrap_or(u64::MAX);
        for (limit, value, least) in [
            (Pressure::UnappliedEntries, self.unapplied_entries, 1),
            (
                Pressure::UnappliedBytes,
                self.unapplied_bytes,
                LEAST_UNAPPLIED_BYTES,
            ),
            (Pressure::OpenRequests, open, 1),
        ] {
            if value < least {
                return Err(BacklogError::Below { limit, least });
            }
        }
        Ok(())
    }
}

/// Entries and the bytes of their frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Extent {
    pub entries: u64,
    pub bytes: u64,
}

/// An entry this leadership proposed for itself, which has not applied.
#[derive(Debug, Clone, Copy)]
struct Own {
    index: u64,
    bytes: u64,
    /// The timer that it fires.
    timer: Option<u64>,
}

/// The state of a host's [`BacklogLimits`], reserved at start. It never grows.
#[derive(Debug)]
pub(crate) struct Gate {
    limits: BacklogLimits,
    slots: usize,
    /// In the order of their indexes: at most the timer slots and two.
    own: VecDeque<Own>,
    own_bytes: u64,
    /// The timers with a firing in `own`, sorted.
    firing: Vec<u64>,
    /// The timers that were due and found no room, sorted, each with the
    /// pass that found it due first.
    waiting: Vec<(u64, u64)>,
    /// The passes so far.
    pass: u64,
    /// The firings to propose in a pass, in their order: the pass that found
    /// each due, its deadline and its timer.
    due: Vec<(u64, u64, u64)>,
    /// The bytes that this call proposed and the log does not hold yet.
    unwritten: u64,
}

#[cfg(test)]
thread_local! {
    /// The reservations of this thread that still work, if a test bounds
    /// them.
    pub(crate) static RESERVATIONS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Room for `more` in a new vector.
pub(crate) fn reserved<T>(more: usize) -> Result<Vec<T>, BacklogError> {
    #[cfg(test)]
    if let Some(left) = RESERVATIONS.get() {
        RESERVATIONS.set(Some(left.checked_sub(1).ok_or(BacklogError::Memory)?));
    }
    let mut reserved = Vec::new();
    reserved
        .try_reserve_exact(more)
        .map_err(|_| BacklogError::Memory)?;
    Ok(reserved)
}

impl Gate {
    pub(crate) fn try_new(limits: BacklogLimits, timers: u32) -> Result<Self, BacklogError> {
        limits.check()?;
        let slots = usize::try_from(timers).map_err(|_| BacklogError::Memory)?;
        let own = slots.checked_add(2).ok_or(BacklogError::Memory)?;
        Ok(Self {
            limits,
            slots,
            own: reserved(own)?.into(),
            own_bytes: 0,
            firing: reserved(slots)?,
            waiting: reserved(slots)?,
            pass: 0,
            due: reserved(slots)?,
            unwritten: 0,
        })
    }

    pub(crate) const fn open_requests(&self) -> usize {
        self.limits.open_requests
    }

    /// Its own entries that wait.
    pub(crate) fn own(&self) -> Extent {
        Extent {
            entries: u64::try_from(self.own.len()).unwrap_or(u64::MAX),
            bytes: self.own_bytes,
        }
    }

    /// Its firings that wait.
    pub(crate) const fn firings(&self) -> usize {
        self.firing.len()
    }

    /// Another leadership, or none: all that waits counts from now on, but
    /// the entry at `first` that opened the term.
    pub(crate) fn lead(&mut self, first: Option<u64>) {
        self.own.clear();
        self.own_bytes = 0;
        self.firing.clear();
        self.waiting.clear();
        if let Some(index) = first {
            self.push(index, FRAME_HEADER_LEN, None);
        }
    }

    /// Its own entry at `index` was proposed.
    pub(crate) fn push(&mut self, index: u64, bytes: u64, timer: Option<u64>) {
        self.own.push_back(Own {
            index,
            bytes,
            timer,
        });
        self.own_bytes = self.own_bytes.saturating_add(bytes);
        if let Some(timer) = timer
            && let Err(at) = self.firing.binary_search(&timer)
        {
            self.firing.insert(at, timer);
        }
    }

    /// The entry at `index` applied.
    pub(crate) fn applied(&mut self, index: u64) {
        while let Some(own) = self.own.pop_front_if(|own| own.index <= index) {
            self.own_bytes = self.own_bytes.saturating_sub(own.bytes);
            if let Some(timer) = own.timer
                && let Ok(at) = self.firing.binary_search(&timer)
            {
                let _ = self.firing.remove(at);
            }
        }
    }

    /// `bytes` were proposed, in this call.
    pub(crate) fn proposed(&mut self, bytes: u64) {
        self.unwritten = self.unwritten.saturating_add(bytes);
    }

    /// The log holds all that was proposed.
    pub(crate) fn written(&mut self) {
        self.unwritten = 0;
    }

    /// What clients may still add when `tail` waits to apply: its entries
    /// written or not, and the bytes of those written.
    pub(crate) fn room(&self, tail: Extent) -> Extent {
        let own = self.own();
        let entries = tail.entries.saturating_sub(own.entries);
        let bytes = tail
            .bytes
            .saturating_add(self.unwritten)
            .saturating_sub(own.bytes);
        Extent {
            entries: self.limits.unapplied_entries.saturating_sub(entries),
            bytes: self.limits.unapplied_bytes.saturating_sub(bytes),
        }
    }

    /// Begins a pass over the timers in `due`, each with its deadline: the
    /// ones without a firing that waits get their turn.
    pub(crate) fn begin(&mut self, due: impl Iterator<Item = (u64, u64)>) {
        self.pass = self.pass.saturating_add(1);
        self.due.clear();
        for (timer, deadline) in due {
            if self.firing.binary_search(&timer).is_ok() {
                continue;
            }
            let since = self
                .waiting
                .binary_search_by_key(&timer, |&(timer, _)| timer)
                .ok()
                .and_then(|at| self.waiting.get(at))
                .map_or(self.pass, |&(_, since)| since);
            self.due.push((since, deadline, timer));
        }
        self.due.sort_unstable();
        self.waiting.clear();
    }

    /// The timer at place `at` of the pass and its deadline, while there is
    /// a place for a firing.
    pub(crate) fn turn(&self, at: usize) -> Option<(u64, u64)> {
        let &(_, deadline, timer) = self.due.get(at)?;
        (self.firing.len() < self.slots).then_some((timer, deadline))
    }

    /// Ends the pass: those from place `at` on found no room.
    pub(crate) fn end(&mut self, at: usize) {
        let left = self.due.get(at..).unwrap_or_default();
        self.waiting
            .extend(left.iter().map(|&(since, _, timer)| (timer, since)));
        self.waiting.sort_unstable();
    }
}

/// A core that takes an entry only within `room`, if there is one, and says
/// how long its frame is.
pub(crate) struct Metered<P> {
    pub core: P,
    pub room: Option<Extent>,
    /// The bytes of the last entry's frame.
    pub frame: u64,
}

impl<P: Propose> Metered<P> {
    pub(crate) const fn new(core: P, room: Option<Extent>) -> Self {
        Self {
            core,
            room,
            frame: 0,
        }
    }
}

impl<P: Propose> Propose for Metered<P> {
    fn leads(&self) -> bool {
        self.core.leads()
    }

    fn propose(&mut self, payload: Vec<u8>) -> Result<(), CoreRefused> {
        self.propose_slice(&payload)
    }

    fn propose_slice(&mut self, payload: &[u8]) -> Result<(), CoreRefused> {
        let frame = u64::try_from(payload.len())
            .unwrap_or(u64::MAX)
            .saturating_add(FRAME_HEADER_LEN);
        // The core's own refusals first: neither gets better with time.
        if self.core.leads()
            && payload.len() <= MAX_ENTRY_PAYLOAD
            && let Some(room) = self.room
        {
            if room.entries == 0 {
                return Err(CoreRefused::Backpressure(Pressure::UnappliedEntries));
            }
            if frame > room.bytes {
                return Err(CoreRefused::Backpressure(Pressure::UnappliedBytes));
            }
        }
        self.core.propose_slice(payload)?;
        self.frame = frame;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(slots: u32) -> Gate {
        Gate::try_new(BacklogLimits::of(&ContainerConfig::default()), slots).unwrap()
    }

    /// One pass over `due` in which the core takes at most `room` firings:
    /// the timers that were proposed, their entries from `index` on.
    fn pass(gate: &mut Gate, due: &[(u64, u64)], room: usize, index: &mut u64) -> Vec<u64> {
        gate.begin(due.iter().copied());
        let mut fired = Vec::new();
        while let Some((timer, _)) = gate.turn(fired.len()) {
            if fired.len() == room {
                break;
            }
            *index += 1;
            gate.push(*index, 60, Some(timer));
            fired.push(timer);
        }
        gate.end(fired.len());
        fired
    }

    /// All slots are due, cancelled and used again with other ids while
    /// nothing applies: with the first entry and the bounds never more than
    /// the slots and two, in memory that does not grow.
    #[test]
    fn slots_that_are_used_again_add_no_own_entries() {
        let mut gate = gate(3);
        let capacity = (gate.own.capacity(), gate.due.capacity());
        gate.lead(Some(1));
        gate.push(2, 80, None);
        let mut index = 2;
        for round in 0..50u64 {
            let due: Vec<_> = (1..=3).map(|slot| (round * 3 + slot, 1)).collect();
            let fired = pass(&mut gate, &due, usize::MAX, &mut index);
            assert_eq!(fired.len(), if round == 0 { 3 } else { 0 });
            assert_eq!(gate.own().entries, 5);
        }
        assert_eq!(gate.own().bytes, FRAME_HEADER_LEN + 80 + 3 * 60);
        assert_eq!(capacity, (gate.own.capacity(), gate.due.capacity()));
        // A place comes back with its entry, and not with the slot.
        gate.applied(3);
        assert_eq!(gate.own().entries, 2);
        assert_eq!(pass(&mut gate, &[(1, 9), (2, 9)], 9, &mut index), [1]);
        gate.applied(index);
        assert_eq!(gate.own(), Extent::default());
        // With the leadership all of them count.
        assert_eq!(pass(&mut gate, &[(7, 9)], 9, &mut index), [7]);
        gate.lead(None);
        assert_eq!(gate.own(), Extent::default());
        assert_eq!(pass(&mut gate, &[(7, 9)], 9, &mut index), [7]);
    }

    /// One place in each pass, and timers that are due again at once: each
    /// waits at most for the ones that were due before it.
    #[test]
    fn the_timers_have_their_turn() {
        let mut gate = gate(4);
        gate.lead(Some(1));
        let mut index = 1;
        let mut all = Vec::new();
        for _ in 0..12 {
            // Timer 9 has the earliest deadline and the others the same.
            let due = [(2, 5), (4, 5), (6, 5), (9, 1)];
            let fired = pass(&mut gate, &due, 1, &mut index);
            gate.applied(index);
            all.extend(fired);
        }
        assert_eq!(all, [9, 2, 4, 6, 9, 2, 4, 6, 9, 2, 4, 6]);
        // One that is no longer due loses its turn.
        assert_eq!(pass(&mut gate, &[(2, 5), (6, 5)], 1, &mut index), [2]);
        gate.applied(index);
        assert_eq!(pass(&mut gate, &[(4, 1), (6, 5)], 1, &mut index), [6]);
    }

    #[test]
    fn the_room_leaves_out_what_is_its_own() {
        let mut gate = gate(1);
        let limits = gate.limits;
        gate.lead(Some(1));
        gate.push(2, 80, None);
        gate.proposed(80);
        let tail = Extent {
            entries: 5,
            bytes: 36 + 300,
        };
        let left = gate.room(tail);
        assert_eq!(left.entries, limits.unapplied_entries - 3);
        assert_eq!(left.bytes, limits.unapplied_bytes - 300);
        gate.written();
        gate.lead(None);
        assert_eq!(gate.room(tail).bytes, limits.unapplied_bytes - 336);
        let over = Extent {
            entries: u64::MAX,
            bytes: u64::MAX,
        };
        assert_eq!(gate.room(over), Extent::default());
    }
}
