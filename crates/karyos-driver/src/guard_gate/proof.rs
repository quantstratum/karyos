// SPDX-License-Identifier: Apache-2.0

//! What is proven of a lane over several destinations (ADR-0151, section 3).
//!
//! Only a `Submitted` report proves a datagram, and only for the membership that
//! it was staged for. For each seat the lane keeps the **runs** of its membership:
//! ranges in which each datagram has such a report. A run never crosses a gap, and
//! a later proven send that fills one joins its neighbours. The part of a run
//! between its first and its last message boundary holds whole messages. It goes
//! into the set of the lane, which outlives the membership.
//!
//! A message is decided in the order of the positions:
//!
//! - with a proof, at once;
//! - it stays open while some membership has each of its frames proven or still to
//!   come: staged, in flight, in a catch-up, or read and not yet staged for it;
//! - else it is a hole. The lane goes on behind it, and it is `Unknown`. Once the
//!   lane has ended, one that ends above everything that may have left stops the
//!   frontier instead: it is `Aborted`.
//!
//! So what one destination lacks is no hole while another one has the message, or
//! can still get it.
//!
//! The sets have a fixed size. A full one forgets its lowest run, which can turn a
//! proof into `Unknown` and never the reverse. Where a catch-up begins inside a
//! message, no boundary is known, so that message can stay open until the catch-up
//! ends.

use super::*;

/// The most runs a set keeps.
const RUNS: usize = 64;

/// The first and the last position in a datagram, its two ends included, at which
/// a message begins or ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bounds {
    pub(crate) first: u64,
    pub(crate) last: u64,
}

impl Bounds {
    fn join(one: Option<Self>, other: Option<Self>) -> Option<Self> {
        match (one, other) {
            (Some(one), Some(other)) => Some(Self {
                first: one.first.min(other.first),
                last: one.last.max(other.last),
            }),
            (one, None) => one,
            (None, other) => other,
        }
    }
}

/// The positions `from` to `to`, and the message boundaries in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Run {
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) bounds: Option<Bounds>,
}

impl Run {
    fn has(&self, position: u64) -> bool {
        self.from <= position && position < self.to
    }

    /// Whether a message boundary in it lies above `position`.
    fn ends_message(&self, position: u64) -> bool {
        self.bounds.is_some_and(|bounds| bounds.last > position)
    }
}

/// Runs in position order. Two of them never touch.
#[derive(Debug)]
struct Runs(Vec<Run>);

impl Runs {
    fn new() -> Self {
        Self(Vec::with_capacity(RUNS))
    }

    /// Puts `run` in and joins it with what it touches; returns the joined one.
    /// Without room the lowest one is forgotten, which can be `run` itself.
    fn add(&mut self, run: Run) -> Run {
        let at = self.0.partition_point(|held| held.to < run.from);
        let touched = self
            .0
            .iter()
            .skip(at)
            .take_while(|held| held.from <= run.to)
            .count();
        let end = at.saturating_add(touched);
        let joined = self
            .0
            .get(at..end)
            .unwrap_or_default()
            .iter()
            .fold(run, |sum, held| Run {
                from: sum.from.min(held.from),
                to: sum.to.max(held.to),
                bounds: Bounds::join(sum.bounds, held.bounds),
            });
        if touched > 0 {
            if let Some(held) = self.0.get_mut(at) {
                *held = joined;
            }
            self.0.drain(at.saturating_add(1)..end);
        } else if self.0.len() < RUNS {
            self.0.insert(at, joined);
        } else if let Some(below) = at.checked_sub(1) {
            self.0.remove(0);
            self.0.insert(below, joined);
        }
        joined
    }

    fn at(&self, position: u64) -> Option<&Run> {
        let at = self.0.partition_point(|held| held.to <= position);
        self.0.get(at).filter(|run| run.has(position))
    }

    fn last(&self) -> Option<&Run> {
        self.0.last()
    }

    /// Nobody asks for what ends at or below `position` any more.
    fn forget_below(&mut self, position: u64) {
        let gone = self.0.partition_point(|held| held.to <= position);
        self.0.drain(..gone);
    }
}

/// What a lane knows of the membership at one seat.
#[derive(Debug)]
struct Seat {
    /// It has a membership. Without one nothing is proven here.
    member: bool,
    runs: Runs,
    /// What a catch-up has still to send.
    catch_up: Option<(u64, u64)>,
    /// The last read that it was given, by [`LaneProof::reads`].
    given: u64,
}

/// Whether more can leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// The lane goes on.
    Open,
    /// It aborts: only what is exposed can still be reported.
    Ending,
    /// Nothing is reported any more.
    Over,
}

/// The proof of one lane.
#[derive(Debug)]
pub(super) struct LaneProof {
    seats: Vec<Seat>,
    /// The messages that some membership had whole: only runs of whole messages.
    whole: Runs,
    /// Each message that ends at or below it is decided.
    decided: u64,
    /// The highest end of a hole.
    unknown_hi: u64,
    /// The highest message boundary read.
    boundary: u64,
    /// The highest position read.
    read_hi: u64,
    /// The datagrams read, from 1.
    reads: u64,
    /// The datagram read that not every destination has yet.
    reading: Option<Run>,
    /// What a reset made the lane read again, and has not yet.
    again: Option<(u64, u64)>,
}

impl LaneProof {
    pub(super) fn new(seats: usize) -> Self {
        Self {
            seats: (0..seats)
                .map(|_| Seat {
                    member: false,
                    runs: Runs::new(),
                    catch_up: None,
                    given: 0,
                })
                .collect(),
            whole: Runs::new(),
            decided: 0,
            unknown_hi: 0,
            boundary: 0,
            read_hi: 0,
            reads: 0,
            reading: None,
            again: None,
        }
    }

    /// The lane is read from `start` on, where a message begins.
    pub(super) fn start_at(&mut self, start: u64) {
        self.decided = start;
        self.boundary = start;
        self.read_hi = start;
    }

    /// A membership begins at `seat`, or the one there ended.
    pub(super) fn member(&mut self, seat: usize, begins: bool) {
        if let Some(seat) = self.seats.get_mut(seat) {
            seat.member = begins;
            seat.runs.0.clear();
        }
    }

    /// Whether `seat` has a membership.
    pub(super) fn has_member(&self, seat: usize) -> bool {
        self.seats.get(seat).is_some_and(|seat| seat.member)
    }

    /// The seat is given up.
    pub(super) fn leave(&mut self, seat: usize) {
        self.member(seat, false);
        self.catching_up(seat, None);
    }

    /// The highest run of the membership at `seat`.
    pub(super) fn last_run(&self, seat: usize) -> Option<(u64, u64)> {
        let run = self.seats.get(seat)?.runs.last()?;
        Some((run.from, run.to))
    }

    /// A datagram was read: `run`.
    pub(super) fn read(&mut self, run: Run) {
        self.read_hi = self.read_hi.max(run.to);
        if let Some(bounds) = run.bounds {
            self.boundary = self.boundary.max(bounds.last);
        }
        self.again = self
            .again
            .filter(|(_, until)| run.to < *until)
            .map(|(_, until)| (run.to, until));
        self.reading = Some(run);
        self.reads = self.reads.wrapping_add(1);
    }

    /// The boundaries of the datagram read last, which `seat` gets a copy of.
    pub(super) fn staged(&mut self, seat: usize) -> Option<Bounds> {
        if let Some(seat) = self.seats.get_mut(seat) {
            seat.given = self.reads;
        }
        self.reading.and_then(|run| run.bounds)
    }

    /// Nobody else gets the datagram read last.
    pub(super) fn read_done(&mut self) {
        self.reading = None;
    }

    /// The endpoint was reset, and the lane reads again: from where is not known
    /// yet, but not from below what is decided.
    pub(super) fn reads_again(&mut self) {
        self.again = (self.decided < self.read_hi).then_some((self.decided, self.read_hi));
    }

    /// What a catch-up of `seat` has still to send.
    pub(super) fn catching_up(&mut self, seat: usize, range: Option<(u64, u64)>) {
        if let Some(seat) = self.seats.get_mut(seat) {
            seat.catch_up = range.filter(|(from, to)| from < to);
        }
    }

    /// `run` was provably handed over for the membership at `seat`.
    pub(super) fn prove(&mut self, seat: usize, run: Run) {
        let Some(seat) = self.seats.get_mut(seat).filter(|seat| seat.member) else {
            return;
        };
        let joined = seat.runs.add(run);
        if let Some(Bounds { first, last }) = joined.bounds
            && first < last
        {
            let _ = self.whole.add(Run {
                from: first,
                to: last,
                bounds: joined.bounds,
            });
        }
    }

    /// Decides what can be decided. `heads` are the rings of the seats, and
    /// `left_hi` is the highest end that may have left. Returns the position below
    /// which each message is decided and the highest end of a hole.
    pub(super) fn decide(
        &mut self,
        heads: &[VecDeque<Head>],
        phase: Phase,
        left_hi: u64,
    ) -> (u64, u64) {
        loop {
            if let Some(run) = self.whole.at(self.decided) {
                self.decided = run.to;
                continue;
            }
            if self.decided >= self.boundary || self.is_open(heads, phase) {
                break;
            }
            let next = self.next(heads, phase);
            // Its last frame never left, nor will it: it is `Aborted` by the
            // final word, and so is all that follows.
            if phase != Phase::Open && next > left_hi {
                break;
            }
            self.unknown_hi = self.unknown_hi.max(next);
            self.decided = next;
        }
        self.whole.forget_below(self.decided);
        (self.decided, self.unknown_hi)
    }

    /// Whether some membership can still get the first undecided message whole.
    fn is_open(&self, heads: &[VecDeque<Head>], phase: Phase) -> bool {
        self.seats
            .iter()
            .zip(heads)
            .any(|(seat, ring)| seat.member && self.is_open_at(seat, ring, phase))
    }

    fn is_open_at(&self, seat: &Seat, ring: &VecDeque<Head>, phase: Phase) -> bool {
        let start = self.decided;
        let going_on = phase == Phase::Open;
        let has = |range: Option<(u64, u64)>, at: u64| {
            going_on && range.is_some_and(|(from, to)| from <= at && at < to)
        };
        let (mut at, mut coming) = (start, false);
        loop {
            if let Some(run) = seat.runs.at(at) {
                if run.ends_message(start) {
                    return coming;
                }
                at = run.to;
                continue;
            }
            // No boundary is known in these.
            if has(seat.catch_up, at) || has(self.again, at) {
                return true;
            }
            let staged = ring
                .iter()
                .filter(|head| head.own && (going_on || (head.exposed && phase != Phase::Over)))
                .map(Head::run)
                .find(|run| run.has(at));
            let read = self
                .reading
                .filter(|run| going_on && seat.given != self.reads && run.has(at));
            let Some(run) = staged.or(read) else {
                return false;
            };
            if run.ends_message(start) {
                return true;
            }
            coming = true;
            at = run.to;
        }
    }

    /// The next position above what is decided where another message can be proven
    /// or open. It is a boundary, except where a catch-up or a new read begins.
    fn next(&self, heads: &[VecDeque<Head>], phase: Phase) -> u64 {
        let going_on = phase == Phase::Open;
        let ends = |bounds: Option<Bounds>| {
            bounds
                .into_iter()
                .flat_map(|bounds| [bounds.first, bounds.last])
        };
        let staged = heads.iter().flatten().flat_map(|head| ends(head.bounds));
        let seats = self.seats.iter().flat_map(|seat| {
            let runs = seat.runs.0.iter().flat_map(|run| ends(run.bounds));
            runs.chain(seat.catch_up.filter(|_| going_on).map(|(from, _)| from))
        });
        let whole = self.whole.0.iter().map(|run| run.from);
        let read = ends(self.reading.and_then(|run| run.bounds));
        staged
            .chain(seats)
            .chain(whole)
            .chain(read)
            .chain(self.again.filter(|_| going_on).map(|(from, _)| from))
            .filter(|at| *at > self.decided)
            .fold(self.boundary, u64::min)
    }
}

#[cfg(test)]
mod tests;
