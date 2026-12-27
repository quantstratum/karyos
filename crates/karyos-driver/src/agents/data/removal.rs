// SPDX-License-Identifier: Apache-2.0

//! A network publication's removal linger (`quantstratum-docs:
//! karyos/design/driver-network-agents.md` §7, "Removing a stream";
//! coordinator ACS 16954).
//!
//! At removal the publication admits no new receiver and announces no
//! SETUP, but keeps its incarnation: its lanes drain to their positioned
//! seals through the usual first sends, its repair serves NAKs and its
//! receivers' SMs are still read. Once a lane's first sends reached its
//! seal (its publishers released it and every frame below it was
//! submitted), the lane sends a header-only DATA frame with the EOS flag at
//! the seal, which names the lane's terminal bound to its receivers
//! (network-sessions.md, Liveness and terminal transitions), and repeats it
//! every `interval`. Once a receiver is established, the linger always
//! runs in full, whatever the receivers acknowledge (see "No established
//! receiver" below for the one early end).
//!
//! **A full send buffer.** The sender serves a removal in its publication's
//! turn (`roles/turns.rs`), so an EOS is not left behind the first sends of
//! all others (karyos#1622). With several destinations or paths, one that had
//! no room gets its EOS at the next turn, and does not wait for the repeat,
//! at which the first ones could take the room again. The same holds after an
//! interrupted call and after a peer's error that was reported instead.
//!
//! **Bound.** One timer, `linger` from the removal's start (its first duty),
//! bounds the drain: a lane may never drain (its receivers gone, so the
//! flow-control window never opens; a blocked socket; a stalled required
//! receiver), and the removal never waits for it. A lane not drained by
//! `start + max(linger, interval)` sends no EOS and is given up, counted
//! once per removal (`removals_undrained`), and so is a drained lane whose
//! EOS did not leave by then (`removals_eos_unsent`, which also counts a
//! removal that ends before each destination and path that was tried got
//! one); the bound is never below one
//! EOS interval, so a zero linger still lets the tail drain within one
//! cadence. The removal ends once every lane sent its EOS or was given up,
//! at the later of `start + linger` and the latest first EOS plus
//! `linger`: a lane that drained in time still has its full linger. With a
//! `linger` of 0 each drained lane's EOS goes once and the publication is
//! drained right after; a lost EOS then falls back to the receivers'
//! liveness timeout. Nothing in the removal waits for a TX half: without
//! one the bound still runs.
//!
//! A guarded lane whose guard closed sends no EOS: nothing more leaves the
//! sender (GC-6) and its receivers' images end at their liveness timeout.
//! Its linger runs as if it had sent one, and the removal is counted once
//! as guard closed (`removals_guard_closed`), not as undrained.
//!
//! **No established receiver.** A removal with no established receiver
//! ends at once, with no linger: it drains nothing and nobody would read
//! its EOS. It is counted once (`removals_unestablished`).

use karyos_io::backend::driver::TxHalf;
use karyos_io::lanes::LaneGate;

use super::Outbound;
use super::heartbeat::HeaderSent;
use crate::embedded::StreamTerms;

/// One lane's EOS: its seal and when it was first and last sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LaneEos {
    seal: u64,
    first: u64,
    last: u64,
}

/// The removal state of a publication.
#[derive(Debug)]
pub(crate) struct Removal {
    /// The registration the removal named, echoed when it is drained.
    registration: u64,
    /// `publication_linger`, in the network's clock (ns).
    linger: u64,
    /// The EOS repeat cadence (ns).
    interval: u64,
    /// Per lane, its EOS once sent.
    eos: [Option<LaneEos>; 4],
    /// The removal's first duty, from which `linger` bounds the drain.
    start: Option<u64>,
    /// Per lane, the destinations or paths, a bit each by index, that did
    /// not get the EOS when others got it, and are tried again.
    pub(super) missed: [u64; 4],
    /// Per lane, those that got one, a bit each by index.
    reached: [u64; 4],
    /// Per lane, those where a try failed for good, a bit each by index.
    failed: [u64; 4],
    /// Per lane, those that met a send error, a bit each by index, and when:
    /// they are not tried for a part of the cadence (karyos#1677).
    held: [(u64, u64); 4],
    /// Per lane, given up at the bound: it sends no EOS.
    abandoned: [bool; 4],
    /// Whether an undrained lane was given up, so the removal counts once.
    undrained: bool,
    /// Whether a drained lane was given up, or a destination or path of one
    /// got no EOS, so the removal counts once.
    unsent: bool,
    /// Whether a lane's closed guard withheld its EOS, so the removal
    /// counts once.
    guard_closed: bool,
    /// Whether the linger is over.
    drained: bool,
    /// Whether the drained publication was reported to the conductor.
    reported: bool,
}

impl Removal {
    /// The destination at `index` left the list: those behind it move up.
    pub(super) fn target_removed(&mut self, index: usize) {
        let below = bit(index).wrapping_sub(1);
        for marks in [&mut self.missed, &mut self.reached, &mut self.failed]
            .into_iter()
            .flatten()
        {
            *marks = (*marks & below) | ((*marks >> 1) & !below);
        }
        for (marks, _) in &mut self.held {
            *marks = (*marks & below) | ((*marks >> 1) & !below);
        }
    }

    /// Those of `lane` that wait after a send error at `now`.
    fn held_at(&self, lane: usize, now: u64) -> u64 {
        let pause = self.interval / FAULT_PAUSES;
        self.held
            .get(lane)
            .filter(|(_, since)| now.checked_sub(*since).is_some_and(|age| age < pause))
            .map_or(0, |(marks, _)| *marks)
    }
}

/// The tries of an EOS that keeps meeting a send error in one cadence. A
/// removal without a linger drains for one cadence, so a whole one between two
/// tries would leave it a single try.
const FAULT_PAUSES: u64 = 8;

/// What one removal step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct RemovalStep {
    /// The linger is over.
    pub(crate) drained: bool,
    /// EOS frames submitted.
    pub(crate) sent: u32,
    /// A lane was given up undrained at the bound, for the first time in
    /// this removal.
    pub(crate) gave_up: bool,
    /// A drained lane was given up at the bound, its EOS not sent, or the
    /// removal ended before one of the destinations or paths that were tried
    /// got it, for the first time in this removal.
    pub(crate) unsent: bool,
    /// A lane's closed guard withheld its EOS (it drained, or was given up
    /// at the bound), for the first time in this removal.
    pub(crate) guard_closed: bool,
}

/// The bit of the destination or path at `index` in a mask of them.
pub(super) fn bit(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1u64.checked_shl(index))
        .unwrap_or(0)
}

const _: () = assert!(
    super::MAX_MAX_DESTINATIONS <= 64 && super::MAX_ROUTES <= 64,
    "a bit per destination or path"
);

/// What sending a lane's EOS did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EosSent {
    /// Tried on the destinations or paths asked for.
    Tried {
        /// Those that submitted it, a bit each by index. If none did, it is
        /// tried again at the next cycle.
        submitted: u64,
        /// Those that did not now, but can at the next try, a bit each by
        /// index.
        missed: u64,
        /// Those that met a send error, a bit each by index: they are tried
        /// again after a pause.
        faulted: u64,
        /// Those where it failed for good, a bit each by index: they are not
        /// tried before the next repeat.
        failed: u64,
    },
    /// The lane's guard closed: no EOS leaves it, and its linger runs as
    /// if one did.
    Closed,
}

impl<T: StreamTerms> Outbound<T> {
    /// Starts the removal: no new receiver, no SETUP; the lanes drain to
    /// their seals and then send EOS every `interval` for `linger`.
    pub(crate) fn begin_removal(&mut self, registration: u64, linger: u64, interval: u64) {
        if self.removal.is_none() {
            self.removal = Some(Box::new(Removal {
                registration,
                linger,
                interval,
                eos: [None; 4],
                start: None,
                missed: [0; 4],
                reached: [0; 4],
                failed: [0; 4],
                held: [(0, 0); 4],
                abandoned: [false; 4],
                undrained: false,
                unsent: false,
                guard_closed: false,
                drained: false,
                reported: false,
            }));
        }
    }

    /// Whether the publication is being removed.
    #[must_use]
    pub(crate) fn removing(&self) -> bool {
        self.removal.is_some()
    }

    /// The EOS frames of a removing publication at `now`, on `tx` when the
    /// sender holds its TX half: each lane drained to its seal by the drain
    /// bound sends its EOS when it is due, and one not drained by then is
    /// given up. Returns what it did.
    pub(crate) fn serve_removal<X: TxHalf>(
        &mut self,
        mut tx: Option<&mut X>,
        now: u64,
    ) -> RemovalStep {
        if self.fanout.is_some() {
            return self.serve_fanout_removal(tx, now);
        }
        self.serve_removal_with(
            now,
            |outbound, lane| outbound.drained_seal(lane),
            |outbound, lane, seal, wanted| match tx.as_deref_mut() {
                Some(tx) if wanted & bit(0) != 0 => outbound.send_eos(tx, lane, seal),
                _ => EosSent::Tried {
                    submitted: 0,
                    missed: 0,
                    faulted: 0,
                    failed: 0,
                },
            },
        )
    }

    /// [`Outbound::serve_removal`] with how a lane is drained (`drained`,
    /// its seal once its first sends reached it) and how its EOS is sent
    /// (`send`): one path, or those destinations or live paths whose bit is
    /// in the mask it gets.
    pub(super) fn serve_removal_with(
        &mut self,
        now: u64,
        drained: impl Fn(&Self, usize) -> Option<u64>,
        mut send: impl FnMut(&mut Self, usize, u64, u64) -> EosSent,
    ) -> RemovalStep {
        let mut step = RemovalStep::default();
        let lanes = self.readers.len();
        let Some(removal) = self.removal.as_deref_mut() else {
            return step;
        };
        let start = *removal.start.get_or_insert(now);
        let (linger, interval) = (removal.linger, removal.interval);
        // The drain bound: `linger`, but never less than one EOS interval,
        // so a zero linger still gives the tail the conductor's seal
        // positioning (a later step of the same driver cycle) and one
        // cadence to drain.
        let bound = linger.max(interval);
        // The network clock is monotonic; a reading before the start (never)
        // waits for a later cycle.
        let Some(age) = now.checked_sub(start) else {
            return step;
        };
        for lane in 0..lanes {
            let Some(removal) = self.removal.as_deref() else {
                return step;
            };
            let eos = removal.eos.get(lane).copied().flatten();
            let held = removal.held_at(lane, now);
            let lacking = removal.missed.get(lane).copied().unwrap_or(0);
            let missed = lacking & !held;
            if removal.abandoned.get(lane).copied().unwrap_or(true) {
                continue;
            }
            let seal = drained(self, lane);
            let due = match (seal, eos) {
                // A first EOS only within the drain bound.
                (Some(_), None) => age <= bound,
                (Some(_), Some(eos)) => {
                    linger > 0 && now.checked_sub(eos.last).is_none_or(|gap| gap >= interval)
                }
                (None, _) => false,
            };
            if eos.is_none() && !due && age >= bound {
                // Not drained, or its EOS not sent, by the bound: no EOS,
                // ever. A lane its closed guard stopped is counted as such.
                let closed = self.guard_closed(lane);
                if let Some(removal) = self.removal.as_deref_mut() {
                    if let Some(abandoned) = removal.abandoned.get_mut(lane) {
                        *abandoned = true;
                    }
                    if closed {
                        step.guard_closed |= !std::mem::replace(&mut removal.guard_closed, true);
                        // Not for the send errors that it met before.
                        if let Some(failed) = removal.failed.get_mut(lane) {
                            *failed = 0;
                        }
                    } else if seal.is_some() {
                        step.unsent |= !std::mem::replace(&mut removal.unsent, true);
                    } else if !removal.undrained {
                        removal.undrained = true;
                        step.gave_up = true;
                    }
                }
                continue;
            }
            let (Some(seal), true) = (seal, due || missed != 0) else {
                continue;
            };
            // Those that had no room come first, all of them before a repeat
            // is sent to any: the first ones could take the room each time.
            let mut whole = missed == 0;
            let mut sent = send(self, lane, seal, if whole { !held } else { missed });
            // One path without room does not stop the repeats on another.
            if let EosSent::Tried {
                submitted: 0,
                missed: left,
                faulted: stopped,
                failed: lost,
            } = sent
                && due
                && !whole
                && let EosSent::Tried {
                    submitted,
                    missed: more,
                    faulted,
                    failed,
                } = send(self, lane, seal, !(missed | held))
            {
                // If none took the repeat, it stays due.
                whole = submitted != 0;
                sent = EosSent::Tried {
                    submitted,
                    missed: if whole { left | more } else { left },
                    faulted: stopped | faulted,
                    failed: lost | failed,
                };
            }
            let Some(removal) = self.removal.as_deref_mut() else {
                return step;
            };
            let left = match sent {
                EosSent::Tried {
                    submitted,
                    missed,
                    faulted,
                    failed,
                } => {
                    if submitted != 0
                        && let Some(next) = step.sent.checked_add(1)
                    {
                        step.sent = next;
                    }
                    if let Some(reached) = removal.reached.get_mut(lane) {
                        *reached |= submitted;
                    }
                    if let Some(marks) = removal.failed.get_mut(lane) {
                        *marks |= failed | faulted;
                    }
                    if faulted != 0
                        && let Some(slot) = removal.held.get_mut(lane)
                    {
                        *slot = (held | faulted, now);
                    }
                    whole &= submitted != 0;
                    // Of those that a send error stops, now or before, these
                    // still lack a frame that others got.
                    let stopped = faulted | held;
                    missed | if whole { stopped } else { stopped & lacking }
                }
                EosSent::Closed => {
                    step.guard_closed |= !std::mem::replace(&mut removal.guard_closed, true);
                    if let Some(failed) = removal.failed.get_mut(lane) {
                        *failed = 0;
                    }
                    whole = true;
                    0
                }
            };
            if !whole && missed == 0 {
                // None submitted: all of it stays due.
                continue;
            }
            if let Some(slot) = removal.missed.get_mut(lane) {
                *slot = left;
            }
            if whole && let Some(slot) = removal.eos.get_mut(lane) {
                *slot = Some(match *slot {
                    Some(eos) => LaneEos { last: now, ..eos },
                    None => LaneEos {
                        seal,
                        first: now,
                        last: now,
                    },
                });
            }
        }
        let Some(removal) = self.removal.as_deref_mut() else {
            return step;
        };
        // Every lane sent its EOS or was given up; the bound passed; and the
        // latest first EOS had its full linger.
        let resolved = (0..lanes).all(|lane| {
            removal.eos.get(lane).copied().flatten().is_some()
                || removal.abandoned.get(lane).copied().unwrap_or(true)
        });
        let latest = removal.eos.iter().flatten().map(|eos| eos.first).max();
        let lingered =
            latest.is_none_or(|first| now.checked_sub(first).is_some_and(|gap| gap >= linger));
        // With a short linger, what was missed still has the drain bound.
        let missed = age < bound && removal.missed.iter().any(|missed| *missed != 0);
        // A lane given up was resolved at the drain bound, past `linger`.
        removal.drained |= resolved && age >= linger && lingered && !missed;
        let never = removal
            .missed
            .iter()
            .zip(&removal.failed)
            .zip(&removal.reached)
            .any(|((missed, failed), reached)| (missed | failed) & !reached != 0);
        if removal.drained && never {
            step.unsent |= !std::mem::replace(&mut removal.unsent, true);
        }
        step.drained = removal.drained;
        step
    }

    /// The registration of a drained publication the conductor was not
    /// told of yet.
    #[must_use]
    pub(crate) fn drained_unreported(&self) -> Option<u64> {
        self.removal
            .as_deref()
            .filter(|removal| removal.drained && !removal.reported)
            .map(|removal| removal.registration)
    }

    /// Ends the linger at once: a removing publication with no established
    /// receiver drains nothing, and nobody would read its EOS. Returns
    /// whether this ended it (the first call).
    pub(crate) fn drain_now(&mut self) -> bool {
        self.removal
            .as_deref_mut()
            .is_some_and(|removal| !std::mem::replace(&mut removal.drained, true))
    }

    /// Records that the conductor was told the publication is drained.
    pub(crate) fn drained_reported(&mut self) {
        if let Some(removal) = self.removal.as_deref_mut() {
            removal.reported = true;
        }
    }

    /// The seal of `lane` once its first sends reached it: the seal is
    /// positioned, every frame below it was submitted, or dropped for a
    /// repair to send, and nothing is staged or pending.
    fn drained_seal(&self, lane: usize) -> Option<u64> {
        let seal = self.readers.get(lane)?.seal_position()?;
        let track = self.tracks.get(lane)?;
        let idle = track.staged.is_empty() && self.sender.pending(lane).unwrap_or(0) == 0;
        (idle && track.high >= seal && self.readers.get(lane)?.position() >= seal).then_some(seal)
    }

    /// Whether `lane`'s guard closed: the gate, asked, aborts the lane for
    /// good (GC-6). A lane held only by its rate is not closed.
    fn guard_closed(&mut self, lane: usize) -> bool {
        self.guard
            .as_deref_mut()
            .is_some_and(|guard| !LaneGate::admits(guard, lane) && LaneGate::aborting(guard, lane))
    }

    /// Sends `lane`'s EOS, a header-only DATA frame at `seal`, on the lane's
    /// queue. A lane whose guard closed sends none.
    fn send_eos<X: TxHalf>(&mut self, tx: &mut X, lane: usize, seal: u64) -> EosSent {
        if self.eos_closed(lane) {
            return EosSent::Closed;
        }
        let sent = self.write_heartbeat(tx, lane, seal, true);
        let submitted = sent == HeaderSent::Submitted;
        if submitted && let Some(first) = self.first_sends.first_mut() {
            *first = Some(self.endpoint);
        }
        // Not submitted, it stays due as a whole.
        EosSent::Tried {
            submitted: u64::from(submitted),
            missed: 0,
            faulted: u64::from(sent == HeaderSent::Faulted),
            failed: 0,
        }
    }

    /// Whether `lane`'s guard closed: then no EOS leaves it (GC-6).
    pub(super) fn eos_closed(&mut self, lane: usize) -> bool {
        self.guard
            .as_deref_mut()
            .is_some_and(|guard| !LaneGate::admits(guard, lane))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// karyos#1622: the marks of the destinations behind a removed one move
    /// up with them, at both ends of the list too.
    #[test]
    fn a_removed_destination_takes_its_mark_along() {
        let removal = |missed| Removal {
            registration: 1,
            linger: 0,
            interval: 1,
            eos: [None; 4],
            start: None,
            missed: [missed; 4],
            reached: [missed; 4],
            failed: [missed; 4],
            held: [(missed, 0); 4],
            abandoned: [false; 4],
            undrained: false,
            unsent: false,
            guard_closed: false,
            drained: false,
            reported: false,
        };
        let after = |missed, index| {
            let mut removal = removal(missed);
            removal.target_removed(index);
            assert_eq!(removal.reached, removal.missed);
            assert_eq!(removal.failed, removal.missed);
            assert_eq!(removal.held.map(|(marks, _)| marks), removal.missed);
            removal.missed
        };
        assert_eq!(after(0b1101, 0), [0b110; 4]);
        assert_eq!(after(0b1101, 1), [0b111; 4]);
        assert_eq!(after(0b1101, 2), [0b101; 4]);
        assert_eq!(after(u64::MAX, 63), [u64::MAX >> 1; 4]);
        assert_eq!((bit(0), bit(63), bit(64)), (1, 1 << 63, 0));
    }
}
