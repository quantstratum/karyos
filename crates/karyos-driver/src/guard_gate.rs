// SPDX-License-Identifier: Apache-2.0

//! The guard gate of a lane sender (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, The sender gate and applied epoch,
//! and Rate limits; `driver-network-agents.md` 6.1; G-e2b).
//!
//! A [`GuardGate`] serves one guard for one [`LaneSender`]: the sender's
//! DRR lanes are one publication's lanes, each one guarded incarnation's
//! lane bound to the open epoch it was admitted under. The gate is both
//! the probe's predicate ([`LaneGate::admits`]) and the exposure-time check
//! ([`SenderGate::check`]):
//!
//! - **Guard.** One Acquire load of the guard word per call. A word other
//!   than exactly `(e, Open)` denies and puts the lane's incarnation in
//!   `Aborting` for good; a later reopen cannot resume it. If the observed
//!   epoch is above the applied epoch, the between gates step publishes it
//!   once, with the last positions submitted per lane and the work in flight,
//!   through its [`AppliedEpoch`] cell, which this gate alone writes; it
//!   publishes again as that work drains, for the effective-close
//!   acknowledgement (`crate::guard_ack`). Never the check itself: the report
//!   of the copy that it denies is still to come. One that says that the copy
//!   left, or that contradicts itself, is in flight until its endpoint is reset
//!   or gone, a fault of its lane, and asks for that reset.
//! - **What goes past the lanes.** A repeated repair, a header-only frame and a
//!   control ask the same word and the same lease when they are flushed, once for
//!   each, and take no tokens. Their handoff is judged as that of a first send, so
//!   a late control stops the gate as late DATA does (karyos#1735).
//! - **Submission frontier.** For a guarded network publication
//!   ([`GuardGate::set_frontier`]), the gate publishes per lane, every
//!   cycle it changed, the frontier the driver's outcome walker records by
//!   (`karyos_sys::submission_frontier`): `resolved`, prefix-closed (the
//!   start of the lowest position no copy of which was submitted yet, or
//!   that a rewind or an abort holds back); `unknown_hi`, the highest end
//!   that may have left unproven or that no first send will take;
//!   `sent_hi`, the highest end that may have left at all (submitted, in
//!   `unknown_hi`, or a copy that may have left while another route holds
//!   one), which one route's copy can put above
//!   `resolved`; and `staged_hi`. A position whose last copy left with none submitted is a
//!   hole: `Unknown` if a copy may have left, held back if a rewind stages
//!   it again or an abort means it never leaves, `Unknown` otherwise (a
//!   reliable lane may repair it). A reset never lowers `unknown_hi`. A
//!   lane is final once it aborts with no exposure unreported, or at its
//!   removal ([`GuardGate::finish_removed`]). The acknowledgement's
//!   positions are each lane's `resolved`.
//! - **Rate.** The authoritative bucket of the publication, one per gate:
//!   a channel's lanes are one publication (GC-5, ACS 15344). A datagram
//!   costs one message token per message it starts and its length in byte
//!   tokens. A head the bucket cannot pay for is held in order, never
//!   skipped. Its lane keeps its DRR deficit and its visit, and while it waits
//!   no other lane takes tokens (karyos#1644). The sender's scheduler keeps
//!   that turn; the gate only answers, for the head the sender would send,
//!   whether it is paid or exempt, can be paid now, or cannot
//!   ([`LaneGate::rate`]).
//!   Tokens are reserved when an exposure is permitted and kept once the
//!   head is reported submitted (or unknown, which may have left), and while
//!   its report is missing or contradicts the record (karyos#1736). A head
//!   exposed again while pending is not charged twice; a head that left
//!   without exposure, or that an abort or a reopen drops unexposed, gets its
//!   tokens back. One that a reopen drops after its exposure and before its
//!   result may have left: its tokens stay (karyos#1664).
//!   A datagram pays once, whatever sends it: a first send, a repair, or the
//!   lane that reads it again after a reset. The gate keeps two notes per
//!   lane, each of up to 64 ranges, until the receivers consumed them. One is
//!   what has not provably left: a repair that touches it is checked as a
//!   first send, by the guard, the lease and the handoff. The other is what
//!   was not paid for: such a repair takes tokens only if it touches this one
//!   too. A datagram that may have left was paid for and has not provably
//!   left, so it is checked and takes none.
//!   A repair and a staged copy of the same datagram pay once between them,
//!   whichever is exposed first. After a reset a lane may pack its messages
//!   into other datagrams than before: one that holds a message that was paid
//!   for and one that was not pays for both.
//!   While a repair waits for the rate, the first sends
//!   of every lane that take tokens wait behind it, until the next round of
//!   repairs (karyos#1635). At the bound, neighbouring ranges are joined, so
//!   what lies between them may be checked or charged once more.
//! - **Control reserve.** With a reserve ([`GuardGate::set_control_reserve`],
//!   R-CORE-21), the gate keeps a second bucket, of the reserve's message
//!   rate and burst and, at the largest datagram, its byte rate and burst.
//!   Cancel and resolve traffic ([`TrafficClass::Control`]) is charged
//!   there alone ([`GuardGate::admit_control`]) and ordinary traffic only
//!   in the publication's bucket, so ordinary traffic never spends what a
//!   cancel needs. Control traffic never borrows from the publication's
//!   bucket: once its own is empty, a control frame waits for it to refill,
//!   so it never goes past the reserve. A policy change never touches the
//!   control bucket. Without a reserve, control traffic shares the
//!   publication's bucket, as before R-CORE-21's held-back capacity.
//! - **Faults.** The sender says which lane it flushes
//!   ([`LaneGate::flushing`]); an exposure that is not that lane's next
//!   heads, in order, is a sender fault: denied, and the lane aborts for
//!   good with [`AbortCause::Fault`] for the control path to report.
//!
//! - **Routes.** A publication over redundant paths (redundant-paths.md
//!   RP-10; rp-w4b2a) has one gate over a [`RoutedLaneSender`]: each lane
//!   keeps one ring of heads per route, in that route's order, and an
//!   exposure is placed on the route whose next head carries its first
//!   token (tokens are unique across a publication's routes). Every
//!   exposure on every route loads the guard, so a close between two
//!   routes' exposures denies the later one. A position is charged once,
//!   at its first permitted copy, and its tokens come back only when no
//!   copy of it is left on any route and none was sent. The submitted
//!   positions are the highest position submitted on any route, and the
//!   work in flight counts every route's.
//!
//! - **Destinations.** A publication over several destinations (ADR-0151) has
//!   one gate over all of them, in the submodule `seats`: each destination has
//!   a seat, a ring of heads for each lane as a route has, and everything that
//!   leaves for it asks this gate. The copies of a datagram share one charge
//!   and are not atomic: a close between two of them denies the later one. A
//!   message is `Submitted` when every frame of it was provably handed over for
//!   one and the same membership, and copies at different destinations never add up
//!   to one: the submodule `proof` decides that in place of the charges. The
//!   rows of the acknowledgement say what was proven for each.
//!
//! The gate and its sender stay in step through [`GuardGate::stage`] and
//! [`GuardGate::reopen`] (or [`GuardGate::stage_copy`] and
//! [`GuardGate::reopen_route`] over routes), which act on both; the sender
//! reports each head that left its queue through [`LaneGate::left`]
//! ([`LaneSender::reopen`] alone does not, so a reopen goes through the
//! gate). The gate allocates only in [`GuardGate::new`].
//!
//! [`LaneSender`]: karyos_io::lanes::LaneSender
//! [`LaneSender::reopen`]: karyos_io::lanes::LaneSender::reopen
//! [`RoutedLaneSender`]: karyos_io::lanes::routes::RoutedLaneSender

use std::collections::VecDeque;
use std::sync::Arc;

use core::num::NonZeroU16;

use karyos_client::SharedWords;
use karyos_io::backend::{
    BackendEpoch, Exposure, GateDecision, SenderGate, SenderToken, TxQueueId, TxTicket,
};
use karyos_io::lanes::routes::{MAX_ROUTES, RoutedLaneSender, RoutedStaged};
use karyos_io::lanes::{HeadRate, LaneGate, LaneSender, Left, StageError, Staged};
use karyos_sys::applied_epoch::{Applied, AppliedEpoch};
use karyos_sys::frame::FrameType;
use karyos_sys::frame::Lane;
use karyos_sys::guard::{self, GuardState};
use karyos_sys::rate_limit::{Rate, RateLimiter, RatePolicy, RatePolicyError, TrafficClass};
use karyos_sys::submission_frontier::{Frontier, SubmissionFrontier};

use crate::guard_streams::{REASON_DRIVER_SHUTDOWN, REASON_GUARD_CLOSED, REASON_PUBLICATION_FAULT};

/// One DRR lane of a gate: a guarded incarnation's publication lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLane {
    /// The publication lane, which indexes the applied positions.
    pub lane: Lane,
    /// The open epoch the incarnation was admitted under.
    pub epoch: u64,
    /// Heads the lane may record: its queue's bound.
    pub bound: usize,
}

/// A datagram staged on a lane, as the gate charges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateHead {
    /// The token the datagram was committed with.
    pub token: SenderToken,
    /// Its length in bytes: its byte charge.
    pub length: u64,
    /// The messages it starts (frames that begin a message): its message
    /// charge (`quantstratum-docs: karyos/design/aggregate-lanes.md`, a
    /// datagram may carry several frames).
    pub messages: u64,
    /// The stream position it starts at.
    pub start: u64,
    /// The stream position just past it.
    pub end: u64,
}

/// Why a gate could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GateError {
    /// The policy cannot be enforced: a zero rate or burst, or a byte burst
    /// below the largest datagram the route builds, which would then wait
    /// for good.
    #[error(transparent)]
    InvalidRatePolicy(RatePolicyError),
    /// The publication has several destinations, and the cell is not the one that
    /// its rows are in.
    #[error("the cell is not that of the destinations' rows")]
    Rows,
    /// The gate's lanes are not the sender's lanes, one for one.
    #[error("the gate has {gate} lanes, not the sender's")]
    LaneCount {
        /// The gate's lane count.
        gate: usize,
    },
}

/// Why [`GuardGate::stage`] refused a head; nothing is recorded on error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GateStageError {
    /// No such lane.
    #[error("no gate lane {lane}")]
    UnknownLane {
        /// The lane named.
        lane: usize,
    },
    /// The lane already records its bound.
    #[error("gate lane {lane} is full")]
    Full {
        /// The lane named.
        lane: usize,
    },
    /// The gate's record of the lane and the sender's disagree.
    #[error("gate lane {lane} is out of step with its sender")]
    OutOfStep {
        /// The lane named.
        lane: usize,
    },
    /// The sender refused the record.
    #[error(transparent)]
    Sender(StageError),
}

/// Why a lane's incarnation is aborting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortCause {
    /// Its guard was no longer its open epoch.
    Guard,
    /// The sender's exposure or report contradicted the gate's record.
    Fault,
}

/// What a gate counted, for the driver's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GateCounts {
    /// Exposure checks run.
    pub checks: u64,
    /// Probes and checks that held a head for its rate: not faults. A head
    /// that only another lane's wait keeps back is not counted.
    pub rate_held: u64,
    /// Denials because the guard was not the lane's open epoch, once per
    /// incarnation.
    pub guard_denied: u64,
    /// Incarnations that entered `Aborting`.
    pub aborted: u64,
    /// Applied epochs published.
    pub applied: u64,
    /// Exposures or reports that contradicted the gate's record: a sender
    /// fault.
    pub faults: u64,
    /// Guard words that broke the encoding, treated as closed.
    pub corrupt: u64,
    /// Counts that would have overflowed and kept their last value.
    pub overflows: u64,
    /// Published rate policies the gate refused (a zero rate, or a byte
    /// burst below its largest datagram), each applied as the stricter of
    /// it and the policy in force (R-CORE-21).
    pub policies_refused: u64,
    /// Control frames held because the control bucket (or, without a
    /// reserve, the publication's) could not pay for them (R-CORE-21).
    pub control_held: u64,
}

/// The words of [`GuardGate::rate_cells`] (R-CORE-40, karyos#741).
pub const RATE_CELLS: usize = 12;
/// A bit of [`GuardGate::rate_cells`]'s first word: the publication's
/// bucket exists.
pub const RATE_LIMITERS_PUBLICATION: u64 = 1;
/// A bit of the first word: the publication's bucket limits bytes too.
pub const RATE_LIMITERS_PUBLICATION_BYTES: u64 = 2;
/// A bit of the first word: the control bucket exists (a control reserve).
pub const RATE_LIMITERS_CONTROL: u64 = 4;
/// A bit of the first word: the control bucket limits bytes too.
pub const RATE_LIMITERS_CONTROL_BYTES: u64 = 8;

/// What [`GuardGate::admit_control`] decided for a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum ControlAdmission {
    /// Sent now: its tokens were taken from the control bucket (or, without
    /// a reserve, the publication's; or none, without either).
    Admitted,
    /// Its bucket cannot pay for it now: it waits for the bucket to refill
    /// and is offered again at a later serve, never dropped and never paid
    /// from the publication's bucket.
    Held,
    /// Not cancel or resolve traffic ([`TrafficClass::of`]): ordinary
    /// traffic goes through the lanes, unmetered traffic through no bucket.
    NotControl,
}

/// Adds one to `count`; at its end it keeps its value and `overflows`
/// counts it (SPEC.md section 14: checked, never wrapped).
fn bump(count: &mut u64, overflows: &mut u64) {
    match count.checked_add(1) {
        Some(next) => *count = next,
        None => {
            if let Some(next) = overflows.checked_add(1) {
                *overflows = next;
            }
        }
    }
}

/// One copy of a datagram on one route.
#[derive(Debug, Clone, Copy)]
struct Head {
    head: GateHead,
    ticket: TxTicket,
    /// It was permitted: backend work in flight until it leaves.
    exposed: bool,
    /// The message boundaries in it, over several destinations.
    bounds: Option<Bounds>,
    /// It was staged for the membership that its seat has now, so its report
    /// proves something for it.
    own: bool,
}

impl Head {
    const fn run(&self) -> Run {
        Run {
            from: self.head.start,
            to: self.head.end,
            bounds: self.bounds,
        }
    }
}

/// One position of a lane, as its copies on the routes hold it: charged
/// once, whichever copy is permitted first.
#[derive(Debug, Clone, Copy)]
struct Charge {
    /// The first copy's head: its length, messages and end are every
    /// copy's.
    head: GateHead,
    /// Copies staged and not yet left.
    holders: usize,
    /// Its tokens are reserved.
    charged: bool,
    /// The message tokens taken so far for one that is not charged yet: it
    /// starts more messages than the burst a policy lowered since.
    advance: u64,
    /// Let through while the gate had no rate, read again after it was paid
    /// for, or paid for by a repair since: never charged, so never refunded,
    /// nor charged for a later copy once a policy is adopted.
    exempt: bool,
    /// A copy left submitted or unknown, or a repair that these tokens paid
    /// for: they stay.
    sent: bool,
    /// A copy left submitted: a backend took it.
    submitted: bool,
    /// A copy may have left unproven: `Unknown`, or an exposure that a
    /// reset or a divergence cut short.
    maybe_sent: bool,
}

/// How a copy left its ring, for its position's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// A backend took it.
    Submitted,
    /// It may have left, unproven.
    MaybeSent,
    /// It never left.
    Unsent,
}

/// One lane's submission frontier as the gate keeps it
/// (`karyos_sys::submission_frontier`).
#[derive(Debug, Default)]
struct LaneFrontier {
    /// The highest end staged.
    staged_hi: u64,
    /// The end of the last datagram staged, or where the lane starts: one
    /// starting above it leaves a gap that no first send covers.
    next: u64,
    /// The highest end of a datagram that may have left unproven, or that
    /// left no copy outside a close.
    unknown_hi: u64,
    /// A rewound reset's returned datagrams, `(start, until)`: from `start`
    /// they wait to be staged again, up to the end `until` staged before
    /// the reset.
    rewound: Option<(u64, u64)>,
    /// The start of the lowest datagram an abort left unsent: nothing from
    /// it on is ever submitted.
    aborted: Option<u64>,
    /// The prefix-closed position last computed.
    resolved: u64,
    /// What the cell was last given.
    published: Option<Frontier>,
    /// The final word was set.
    finished: bool,
    /// The highest end of a copy that may have left. It counts at once, while
    /// another route still holds a copy: the lane can be final before that one is
    /// taken back (karyos#1730). No hole by itself: the other copy can still be
    /// submitted. Over several destinations a proven copy counts too, and the
    /// final word needs it.
    left_hi: u64,
    /// Over several destinations, what decides instead of the charges.
    proof: Option<Box<LaneProof>>,
    /// What has not provably left: a repair there may be its first exposure,
    /// so it passes the gate ([`GuardGate::check_repair`]). Only these take
    /// a range out:
    /// - a first send reported submitted ([`LaneGate::left`]);
    /// - a repair reported submitted ([`GuardGate::repaired`]);
    /// - what every receiver consumed or the lane no longer retains, which no
    ///   repair is asked for ([`GuardGate::consumed`]).
    ///
    /// A copy of unknown exposure, returned or dropped stays, and so does one
    /// that a reopen, an abort or a path that left or is away took back. What
    /// lies below the lane's start is in it too: this gate did not send it.
    unsent: Ranges,
    /// What the rate was not paid for. What may have left was paid for, so
    /// these take a range out as well, and leave it in `unsent`: a first send
    /// or a repair of unknown exposure, and a copy that was exposed and had no
    /// result when a reopen or its path going away took it back.
    unpaid: Ranges,
}

/// The most ranges [`Ranges`] keeps apart.
const UNSENT_RANGES: usize = 64;

/// Positions of a lane that were read for a first send, less what was taken
/// out since: ranges in position order, apart from each other. At its bound it
/// errs strict: a range may then hold what was taken out, which is checked or
/// charged once more, never the reverse.
#[derive(Debug, Clone)]
struct Ranges {
    /// Up to [`UNSENT_RANGES`], allocated at construction.
    ranges: Vec<(u64, u64)>,
    /// The highest end read. What lies below was entered once, so a datagram
    /// that a reset reads again is not entered again.
    read_hi: u64,
}

impl Default for Ranges {
    fn default() -> Self {
        Self {
            ranges: Vec::with_capacity(UNSENT_RANGES),
            read_hi: 0,
        }
    }
}

impl Ranges {
    /// The lane was read up to `end`.
    fn read(&mut self, end: u64) {
        let start = self.read_hi;
        if start >= end {
            return;
        }
        self.read_hi = end;
        if let Some(last) = self.ranges.last_mut()
            && last.1 == start
        {
            last.1 = end;
            return;
        }
        if self.ranges.len() >= UNSENT_RANGES {
            self.join_nearest();
        }
        self.ranges.push((start, end));
    }

    /// Joins the two neighbours with the least between them.
    fn join_nearest(&mut self) {
        let gap = |pair: &[(u64, u64)]| match pair {
            [(_, end), (start, _)] => start.saturating_sub(*end),
            _ => u64::MAX,
        };
        let nearest = self
            .ranges
            .windows(2)
            .enumerate()
            .min_by_key(|(_, pair)| gap(pair))
            .map(|(at, _)| at.saturating_add(1));
        if let Some(at) = nearest
            && at < self.ranges.len()
        {
            let (_, end) = self.ranges.remove(at);
            if let Some(low) = at.checked_sub(1).and_then(|at| self.ranges.get_mut(at)) {
                low.1 = end;
            }
        }
    }

    /// The first range that `start` to `end` touches.
    fn find(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        self.ranges
            .iter()
            .copied()
            .find(|(low, high)| *low < end && start < *high)
    }

    /// Whether all of `start` to `end` was read before and taken out since.
    fn taken(&self, start: u64, end: u64) -> bool {
        end <= self.read_hi && self.find(start, end).is_none()
    }

    /// Whether `start` to `end` can be taken out: only a part in the middle
    /// of a range needs room, for the second half.
    fn can_take(&self, start: u64, end: u64) -> bool {
        self.ranges.len() < UNSENT_RANGES
            || !self
                .ranges
                .iter()
                .any(|(low, high)| *low < start && end < *high)
    }

    /// `start` to `end` left or was paid for, or nobody will ask for it. A
    /// part that there is no room to take out stays.
    fn take(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut at = 0;
        while let Some((low, high)) = self.ranges.get(at).copied() {
            if low >= end {
                return;
            }
            let (below, above) = (low < start, end < high);
            if high <= start {
                at = at.saturating_add(1);
            } else if below && above {
                if self.ranges.len() < UNSENT_RANGES {
                    if let Some(range) = self.ranges.get_mut(at) {
                        range.1 = start;
                    }
                    self.ranges.insert(at.saturating_add(1), (end, high));
                }
                return;
            } else if below || above {
                if let Some(range) = self.ranges.get_mut(at) {
                    *range = if below { (low, start) } else { (end, high) };
                }
                at = at.saturating_add(1);
            } else {
                self.ranges.remove(at);
            }
        }
    }
}

impl LaneFrontier {
    /// What ends at `end` may have left. On one path, and over redundant ones, it is
    /// told only for what has no proof, and that is a hole. Over several destinations
    /// it says no more than that, and the final word needs it.
    fn may_have_left(&mut self, end: u64) {
        if self.proof.is_some() {
            self.left_hi = self.left_hi.max(end);
        } else {
            self.unknown_hi = self.unknown_hi.max(end);
        }
    }

    /// The last copy of `charge`'s position left: a hole unless a copy was
    /// submitted. `aborting` and `rewound` say what the next sends will do.
    /// Over several destinations a datagram decides nothing: [`LaneProof`] does.
    fn decided(&mut self, charge: &Charge, aborting: bool, rewound: bool) {
        if charge.submitted || self.proof.is_some() {
            return;
        }
        let (start, end) = (charge.head.start, charge.head.end);
        if charge.maybe_sent {
            self.unknown_hi = self.unknown_hi.max(end);
        } else if aborting {
            self.aborted = Some(self.aborted.map_or(start, |held| held.min(start)));
        } else if rewound {
            let until = self.staged_hi;
            self.rewound = Some(match self.rewound {
                Some((held, at)) => (held.min(start), at.max(until)),
                None => (start, until),
            });
        } else {
            // No copy left and no first send will take it: a reliable lane
            // may still repair it, so it may have been sent (decision 1 of
            // the records plan: never `Submitted`).
            self.unknown_hi = self.unknown_hi.max(end);
        }
    }

    /// A copy of `head` was staged. Over several destinations the lane keeps no
    /// note of what has not provably left, as every repair is checked
    /// ([`GuardGate::unsent`]), and [`LaneProof`] knows the holes.
    fn staged(&mut self, head: &GateHead) {
        let one = self.proof.is_none();
        // Positions read and never staged (a commit that failed): no first
        // send covers them, only a repair.
        if one && head.start > self.next {
            self.unknown_hi = self.unknown_hi.max(head.start);
        }
        self.next = head.end;
        if one {
            self.unsent.read(head.end);
        }
        self.unpaid.read(head.end);
        self.staged_hi = self.staged_hi.max(head.end);
        // A rewind stages the returned datagrams again: each one covered
        // holds the frontier as any staged one does.
        if let Some((start, until)) = self.rewound
            && head.start <= start
            && head.end > start
        {
            self.rewound = (head.end < until).then_some((head.end, until));
        }
    }
}

#[derive(Debug)]
struct State {
    lane: Lane,
    epoch: u64,
    /// One ring per route, or per seat, in its order.
    heads: Vec<VecDeque<Head>>,
    /// The positions the rings hold, in position order.
    charges: VecDeque<Charge>,
    bound: usize,
    aborting: Option<AbortCause>,
    /// Per route or seat, heads that left with an unproven exposure
    /// (`Unknown`), in flight until the control path resolves them with a
    /// reopen.
    unknown: Vec<u64>,
    /// Per route or seat, whether a header-only frame is one of `unknown`: its
    /// queue takes nothing more until that ends.
    headers: Vec<bool>,
    /// The last charge is of a datagram that its destinations still get: the
    /// read holds it as a copy does ([`GuardGate::read`]).
    reading: bool,
    /// Its submission frontier.
    frontier: LaneFrontier,
}

impl State {
    /// The position of the next head with `ticket`, at `seat` or on some
    /// route. Not always the lowest position held: a route that lags may still
    /// hold one that another route sent.
    fn charge_of(&self, ticket: TxTicket, seat: Option<usize>) -> Option<&Charge> {
        let own = |entry: &&Head| entry.ticket == ticket;
        let next = match seat {
            Some(seat) => self.heads.get(seat)?.front().filter(own),
            None => self.heads.iter().filter_map(VecDeque::front).find(own),
        };
        let end = next?.head.end;
        // In position order, and most often the first.
        match self.charges.front() {
            Some(charge) if charge.head.end == end => Some(charge),
            _ => {
                let at = self
                    .charges
                    .binary_search_by_key(&end, |charge| charge.head.end)
                    .ok()?;
                self.charges.get(at)
            }
        }
    }
}

impl Charge {
    /// `head` with one holder; `paid`: it was paid for before.
    const fn new(head: GateHead, paid: bool) -> Self {
        Self {
            head,
            holders: 1,
            charged: false,
            advance: 0,
            exempt: paid,
            sent: false,
            submitted: false,
            maybe_sent: false,
        }
    }

    /// What the bucket pays next for it, in bytes and messages, and whether
    /// that is all it still owes. No more messages than the burst at once.
    fn payment(&self, limiter: &RateLimiter) -> (u64, u64, bool) {
        let owed = self.head.messages.saturating_sub(self.advance);
        let burst = limiter.policy().messages.burst;
        if owed > burst {
            (0, burst, false)
        } else {
            (self.head.length, owed, true)
        }
    }

    /// Whether it takes no tokens: paid, exempt, or nothing in it costs any,
    /// as a later part of a large message under a message rate alone.
    fn is_paid(&self, limiter: &RateLimiter) -> bool {
        self.charged || self.exempt || (self.head.messages == 0 && limiter.policy().bytes.is_none())
    }

    /// Whether the bucket holds the next payment.
    fn payable(&self, limiter: &RateLimiter) -> bool {
        let (length, messages, _) = self.payment(limiter);
        limiter.admits_datagram(length, messages)
    }

    /// Takes the next payment; whether it is charged now.
    fn pay(&mut self, limiter: &mut RateLimiter) -> bool {
        let (length, messages, all) = self.payment(limiter);
        if !limiter.try_admit_datagram(length, messages) {
            return false;
        }
        if all {
            self.advance = 0;
            self.charged = true;
        } else {
            self.advance = self.advance.saturating_add(messages);
        }
        all
    }
}

fn refund(limiter: &mut Option<RateLimiter>, charge: &mut Charge) {
    if let Some(limiter) = limiter {
        if charge.charged {
            limiter.refund_datagram(charge.head.length, charge.head.messages);
        } else if charge.advance > 0 {
            limiter.refund_datagram(0, charge.advance);
        }
    }
    charge.charged = false;
    charge.advance = 0;
}

/// A copy ending at `end` left its ring, `sent` or not: once no copy of
/// its position is left, the position goes, refunded unless one was sent.
/// Returns the position's charge once its last copy left, for its record
/// (`fate` is this copy's).
fn settle(
    limiter: &mut Option<RateLimiter>,
    charges: &mut VecDeque<Charge>,
    end: u64,
    sent: bool,
    fate: Fate,
) -> Option<Charge> {
    let index = charges.iter().position(|charge| charge.head.end == end)?;
    let charge = charges.get_mut(index)?;
    charge.sent |= sent;
    match fate {
        Fate::Submitted => charge.submitted = true,
        Fate::MaybeSent => charge.maybe_sent = true,
        Fate::Unsent => {}
    }
    // Each ring entry was counted as a holder when staged: never zero here.
    let left = charge.holders.checked_sub(1)?;
    charge.holders = left;
    if left == 0 {
        if !charge.sent {
            refund(limiter, charge);
        }
        return charges.remove(index);
    }
    None
}

/// `state`'s prefix-closed position, never lower than before: the start of
/// the lowest datagram no copy of which was submitted yet, or of the lowest
/// one a rewind or an abort holds back, else the highest end staged.
///
/// Over several destinations [`LaneProof`] decides it, and `over` says that no
/// report comes any more.
fn resolve(state: &mut State, over: bool) -> u64 {
    let frontier = &mut state.frontier;
    if let Some(proof) = &mut frontier.proof {
        let phase = match state.aborting {
            _ if over => Phase::Over,
            Some(_) => Phase::Ending,
            None => Phase::Open,
        };
        (frontier.resolved, frontier.unknown_hi) =
            proof.decide(&state.heads, phase, frontier.left_hi);
        return frontier.resolved;
    }
    let mut resolved = state
        .charges
        .iter()
        .find(|charge| !charge.submitted)
        .map_or(frontier.staged_hi, |charge| charge.head.start);
    if let Some((start, _)) = frontier.rewound {
        resolved = resolved.min(start);
    }
    if let Some(start) = frontier.aborted {
        resolved = resolved.min(start);
    }
    frontier.resolved = frontier.resolved.max(resolved);
    frontier.resolved
}

/// The stricter of `a` and `b`, bucket by bucket: the lower rate and the
/// lower burst, and a byte bucket if either has one (R-CORE-21).
fn stricter(a: &RatePolicy, b: &RatePolicy) -> RatePolicy {
    use karyos_sys::rate_limit::Rate;

    let min = |a: Rate, b: Rate| Rate {
        per_second: a.per_second.min(b.per_second),
        burst: a.burst.min(b.burst),
    };
    RatePolicy {
        messages: min(a.messages, b.messages),
        bytes: match (a.bytes, b.bytes) {
            (Some(a), Some(b)) => Some(min(a, b)),
            (one, None) | (None, one) => one,
        },
    }
}

/// A gate's view of its publication's policy slot.
struct PolicySlot {
    words: Arc<dyn SharedWords>,
    /// The slot's sequence word when it was last read whole.
    sequence: u64,
    /// The policy version applied.
    version: u64,
}

impl core::fmt::Debug for PolicySlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicySlot")
            .field("sequence", &self.sequence)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl PolicySlot {
    /// Applies a newer published policy to `limiter` at `now`, creating it
    /// empty for a gate built with no rate (a rateless lane's publication
    /// getting one): a policy taken at run time never grants tokens. An
    /// unchanged sequence word is one Acquire load; a torn read waits for
    /// the next call.
    ///
    /// A policy the gate refuses (a zero rate, or a byte burst below its
    /// largest datagram) is counted in `counts.policies_refused`, and its
    /// version is applied as the stricter of it and the policy in force.
    /// That merge is not validated, on purpose: it fails closed, so a byte
    /// bucket no datagram fits holds the lanes until a valid version.
    fn refresh(
        &mut self,
        limiter: &mut Option<RateLimiter>,
        max_datagram: u64,
        counts: &mut GateCounts,
        now: u64,
    ) {
        use karyos_sys::rate_policy_slot::{SEQUENCE, SlotRead, try_read_sequenced};

        if self.words.load_acquire(SEQUENCE) == Some(self.sequence) {
            return;
        }
        // The sequence the read validated, never one loaded after it: a
        // publication completed in between must still look new.
        let (read, sequence) = try_read_sequenced(&*self.words, 0);
        if let SlotRead::Policy { version, policy } = read
            && version > self.version
        {
            // Fail closed: the driver validates against the same bound, so
            // a refusal is never reached from it; were it, the gate limits
            // with the stricter of the policy in force and the one refused,
            // never the looser, counted for the agent (`network rate
            // policies refused`). A refused policy with no policy in force
            // holds the lanes as it would.
            let applied = if policy.validate(max_datagram).is_err() {
                bump(&mut counts.policies_refused, &mut counts.overflows);
                limiter
                    .as_ref()
                    .map_or(policy, |held| stricter(&held.policy(), &policy))
            } else {
                policy
            };
            match limiter {
                Some(limiter) => limiter.set_policy(applied, now),
                None => *limiter = Some(RateLimiter::empty(applied, now)),
            }
            self.version = version;
        }
        if let Some(sequence) = sequence {
            self.sequence = sequence;
        }
    }
}

/// The gate of one guard over one lane sender's lanes.
#[derive(Debug)]
pub struct GuardGate {
    word: Arc<dyn SharedWords>,
    cell: Arc<AppliedEpoch>,
    lanes: Vec<State>,
    /// The seats of a publication over several destinations; `None` on one
    /// path and over redundant ones.
    seats: Option<seats::Seats>,
    /// The publication's bucket, shared by its lanes.
    limiter: Option<RateLimiter>,
    /// A repair waits for the rate: first sends wait behind it, on every
    /// lane, or they would take each token as it comes.
    repair_waits: bool,
    /// The control bucket of the reserve, for cancel and resolve traffic
    /// alone (R-CORE-21); `None` without a reserve.
    control: Option<RateLimiter>,
    /// The largest datagram the routes build: a policy's byte burst is
    /// validated against it.
    max_datagram: u64,
    /// Where the driver publishes a changed policy (R-CORE-21), the
    /// sequence word last read whole there, and the version applied.
    policy: Option<PolicySlot>,
    /// The lane the sender is flushing, from [`LaneGate::flushing`].
    flushing: Option<usize>,
    /// It let the first send through that is flushed or was last.
    permitted: bool,
    /// The routes where a first send may have left that it had not let through:
    /// their endpoints need a reset. Several destinations have one endpoint, the
    /// first place.
    defied: [bool; MAX_ROUTES],
    /// The controls of the publication that may have left on each path, and the
    /// epoch of its endpoint. Several destinations have one endpoint, the first
    /// place.
    controls: [Option<(u64, BackendEpoch)>; MAX_ROUTES],
    /// The highest closed epoch applied.
    applied: u64,
    /// It waits for the between gates step to be published.
    unpublished: bool,
    /// Whether this gate has applied a guard close (a closed/changed epoch or
    /// a corrupt guard word), even if a lane had already latched a fault.
    guard_closed: bool,
    /// The in-flight count last published to the cell.
    published_in_flight: u64,
    /// The last position submitted per publication lane.
    submitted: [u64; Lane::COUNT as usize],
    /// The positions last published to the cell: each lane's `resolved`.
    published_positions: [u64; Lane::COUNT as usize],
    /// The walker's submission frontier, for a guarded network
    /// publication.
    frontier: Option<Arc<SubmissionFrontier>>,
    counts: GateCounts,
    /// A managed guard's lease cell (karyos#683): with it, an exposure
    /// also needs the latch clear and the clock before the cutoff, read
    /// with the word in one sequenced read.
    lease: Option<Arc<karyos_sys::guard_lease::LeaseCell>>,
    /// The host time of the last [`GuardGate::set_now`], which a probe's
    /// cutoff check uses.
    now: u64,
    /// The managed guard's handoff: the clock each check reads, the
    /// declared bound `σ` on a handoff, what the batch last permitted was
    /// checked with, and whether a late exposure stopped this gate
    /// (karyos#683, design §4).
    handoff: Handoff,
}

/// A managed gate's handoff state (design §4).
#[derive(Debug, Clone, Copy)]
struct Handoff {
    clock: fn() -> u64,
    bound: u64,
    checked: Option<Checked>,
    breached: bool,
}

/// The clock reading that a check compared with its cutoff: the handoff is
/// measured from it (karyos#1699).
#[derive(Debug, Clone, Copy)]
struct Checked {
    at: u64,
    cutoff: u64,
}

/// Whether [`host_clock`] is a clock here. Without one no managed gate ever
/// permits a send, so the driver refuses the publication instead (ADR-0149).
pub(crate) const HAS_HOST_CLOCK: bool = cfg!(target_os = "linux");

/// The host clock a managed gate's check reads; on a host without one, the
/// largest time, so every check refuses (fail closed).
fn host_clock() -> u64 {
    if HAS_HOST_CLOCK {
        karyos_sys::host_clock::host_monotonic_ns()
    } else {
        u64::MAX
    }
}

impl GuardGate {
    /// A gate over guard word 0 of `word`, writing its applied epoch to
    /// `cell` (this gate's alone), for `lanes` in the DRR lane order of
    /// `sender`, with the publication's `rate` policy, validated against
    /// the largest datagram the route builds, `max_datagram` bytes: the
    /// smaller of the route's own bound and the stream's MTU, which no
    /// datagram exceeds (aggregate-lanes.md). It is never above the MTU
    /// `guard_stream` validated the policy against, so a policy accepted
    /// there is accepted here. Every buffer it will use is allocated here;
    /// the bucket starts full at clock time `now`.
    ///
    /// # Errors
    ///
    /// [`GateError::InvalidRatePolicy`] and [`GateError::LaneCount`].
    pub fn new(
        word: Arc<dyn SharedWords>,
        cell: Arc<AppliedEpoch>,
        lanes: &[GateLane],
        sender: &LaneSender,
        rate: Option<RatePolicy>,
        max_datagram: u64,
        now: u64,
    ) -> Result<Self, GateError> {
        let gate = lanes.len();
        let matches =
            (0..gate).all(|lane| sender.pending(lane).is_some()) && sender.pending(gate).is_none();
        if !matches {
            return Err(GateError::LaneCount { gate });
        }
        Self::build(word, cell, lanes, 1, rate, max_datagram, now)
    }

    /// [`GuardGate::new`] for a publication over redundant paths: the gate
    /// of `sender`'s lanes on each of its routes (module docs).
    ///
    /// # Errors
    ///
    /// [`GateError::InvalidRatePolicy`] and [`GateError::LaneCount`].
    pub fn new_routed(
        word: Arc<dyn SharedWords>,
        cell: Arc<AppliedEpoch>,
        lanes: &[GateLane],
        sender: &RoutedLaneSender,
        rate: Option<RatePolicy>,
        max_datagram: u64,
        now: u64,
    ) -> Result<Self, GateError> {
        let gate = lanes.len();
        let matches = (0..gate).all(|lane| sender.pending(lane, 0).is_some())
            && sender.pending(gate, 0).is_none();
        if !matches {
            return Err(GateError::LaneCount { gate });
        }
        let routes = (0..MAX_ROUTES)
            .filter(|route| sender.pending(0, *route).is_some())
            .count();
        Self::build(word, cell, lanes, routes, rate, max_datagram, now)
    }

    fn build(
        word: Arc<dyn SharedWords>,
        cell: Arc<AppliedEpoch>,
        lanes: &[GateLane],
        routes: usize,
        rate: Option<RatePolicy>,
        max_datagram: u64,
        now: u64,
    ) -> Result<Self, GateError> {
        if let Some(policy) = rate {
            policy
                .validate(max_datagram)
                .map_err(GateError::InvalidRatePolicy)?;
        }
        let gate = lanes.len();
        let lanes = lanes
            .iter()
            .map(|lane| {
                // Each route's ring holds at most a bound: the positions held
                // on all routes together, at most the bound times the routes.
                let held = lane
                    .bound
                    .checked_mul(routes)
                    .ok_or(GateError::LaneCount { gate })?;
                Ok(State {
                    lane: lane.lane,
                    epoch: lane.epoch,
                    heads: (0..routes)
                        .map(|_| VecDeque::with_capacity(lane.bound))
                        .collect(),
                    charges: VecDeque::with_capacity(held),
                    bound: lane.bound,
                    aborting: None,
                    unknown: vec![0; routes],
                    headers: vec![false; routes],
                    reading: false,
                    frontier: LaneFrontier::default(),
                })
            })
            .collect::<Result<Vec<_>, GateError>>()?;
        Ok(Self {
            word,
            cell,
            lanes,
            seats: None,
            limiter: rate.map(|policy| RateLimiter::new(policy, now)),
            repair_waits: false,
            control: None,
            max_datagram,
            policy: None,
            flushing: None,
            permitted: false,
            defied: [false; MAX_ROUTES],
            controls: [None; MAX_ROUTES],
            applied: 0,
            guard_closed: false,
            unpublished: false,
            published_in_flight: 0,
            submitted: [0; Lane::COUNT as usize],
            published_positions: [0; Lane::COUNT as usize],
            frontier: None,
            counts: GateCounts::default(),
            lease: None,
            now,
            handoff: Handoff {
                clock: host_clock,
                bound: 0,
                checked: None,
                breached: false,
            },
        })
    }

    /// Publishes each lane's submission frontier to `frontier` from now on,
    /// for the walker that records a guarded network lane's outcomes
    /// (control path, before the first serve).
    pub fn set_frontier(&mut self, frontier: Arc<SubmissionFrontier>) {
        self.frontier = Some(frontier);
    }

    /// The publication is removed (drained or given up): every lane is
    /// final. An exposure not reported yet may have left, so it is
    /// `Unknown`; what was staged and not exposed never leaves.
    pub fn finish_removed(&mut self) {
        for state in &mut self.lanes {
            let exposed = state
                .heads
                .iter()
                .flatten()
                .filter(|entry| entry.exposed)
                .map(|entry| entry.head.end)
                .max();
            if let Some(end) = exposed {
                state.frontier.may_have_left(end);
            }
        }
        self.publish_frontiers(Some(REASON_DRIVER_SHUTDOWN));
    }

    /// Computes and publishes each lane's frontier; a lane is finished
    /// once it aborts with no exposure unreported, or with `forced` for
    /// every lane.
    fn publish_frontiers(&mut self, forced: Option<u64>) {
        for state in &mut self.lanes {
            let resolved = resolve(state, forced.is_some());
            let submitted = self
                .submitted
                .get(usize::from(state.lane.get()))
                .copied()
                .unwrap_or(0);
            let frontier = &mut state.frontier;
            let current = Frontier {
                resolved,
                unknown_hi: frontier.unknown_hi,
                sent_hi: submitted.max(frontier.unknown_hi).max(frontier.left_hi),
                staged_hi: frontier.staged_hi,
            };
            let Some(cell) = self.frontier.as_deref() else {
                continue;
            };
            if frontier.published != Some(current) {
                cell.publish(state.lane, current);
                frontier.published = Some(current);
            }
            if frontier.finished {
                continue;
            }
            let settled = || state.heads.iter().flatten().all(|entry| !entry.exposed);
            let reason = match (forced, state.aborting) {
                (Some(reason), _) => Some(reason),
                (None, Some(AbortCause::Guard)) if settled() => Some(REASON_GUARD_CLOSED),
                (None, Some(AbortCause::Fault)) if settled() => Some(REASON_PUBLICATION_FAULT),
                (None, _) => None,
            };
            if let Some(reason) = reason {
                // The reasons are nonzero constants below the superseded
                // bit, and the lane is the gate's own: never refused.
                let _ = cell.finish(state.lane, reason);
                frontier.finished = true;
            }
        }
    }

    /// Each lane's `resolved`, computed now, by publication lane: the
    /// acknowledgement's positions.
    fn resolved_positions(&mut self) -> [u64; Lane::COUNT as usize] {
        let mut positions = [0; Lane::COUNT as usize];
        for state in &mut self.lanes {
            let resolved = resolve(state, state.frontier.finished);
            if let Some(slot) = positions.get_mut(usize::from(state.lane.get())) {
                *slot = resolved;
            }
        }
        positions
    }

    /// What the gate counted.
    #[must_use]
    pub fn counts(&self) -> GateCounts {
        self.counts
    }

    /// The applied epoch: the highest closed epoch the gate applied, 0
    /// before any.
    #[must_use]
    pub fn applied_epoch(&self) -> u64 {
        self.applied
    }

    /// Whether the gate has applied a guard close (including a corrupt guard
    /// word or a close observed after a lane already latched a fault).
    #[must_use]
    pub(crate) fn guard_closed(&self) -> bool {
        self.guard_closed
    }

    /// Why `lane`'s incarnation is aborting; `None` while it is not (or for
    /// an unknown lane).
    #[must_use]
    pub fn abort_cause(&self, lane: usize) -> Option<AbortCause> {
        self.lanes.get(lane).and_then(|state| state.aborting)
    }

    /// The last position submitted on publication lane `lane`.
    #[must_use]
    pub fn last_submitted(&self, lane: Lane) -> u64 {
        self.submitted
            .get(usize::from(lane.get()))
            .copied()
            .unwrap_or(0)
    }

    /// Whole message tokens the bucket holds; `None` without a rate.
    #[must_use]
    pub fn message_tokens(&self) -> Option<u64> {
        self.limiter.as_ref().map(RateLimiter::message_tokens)
    }

    /// Whole byte tokens the bucket holds; `None` without a byte rate.
    #[must_use]
    pub fn byte_tokens(&self) -> Option<u64> {
        self.limiter.as_ref().and_then(RateLimiter::byte_tokens)
    }

    /// Refills the bucket from the clock time `now`, before a serve call.
    /// A backward step earns nothing. A newer policy the driver published
    /// is applied first (R-CORE-21): the bucket earns the old rates up to
    /// `now`, then takes the new ones, its level clamped and never raised.
    /// A gate built with no rate creates its bucket, empty, from the first
    /// policy published. A policy the gate refuses (a zero rate, or a byte
    /// burst below its largest datagram) is counted
    /// (`GateCounts::policies_refused`), and the gate limits with the
    /// stricter of it and the policy in force. One
    /// load decides that nothing changed; a publication in progress is
    /// read at the next call.
    pub fn set_now(&mut self, now: u64) {
        self.now = now;
        if let Some(slot) = &mut self.policy {
            slot.refresh(&mut self.limiter, self.max_datagram, &mut self.counts, now);
        }
        if let Some(limiter) = &mut self.limiter {
            limiter.refill_at(now);
        }
        if let Some(control) = &mut self.control {
            control.refill_at(now);
        }
    }

    /// Holds back `reserve` for cancel and resolve traffic (R-CORE-21): a
    /// control bucket of the reserve's message rate and burst and, at the
    /// largest datagram, of its byte rate and burst
    /// ([`RatePolicy::of_reserve`]), full at clock time `now`. A gate
    /// built for a reincarnation gets it full too: it bounds only control
    /// traffic, and a cancel right after a reopen must not wait. A second
    /// call replaces it.
    ///
    /// # Errors
    ///
    /// [`GateError::InvalidRatePolicy`] for a zero rate or burst, or a
    /// largest datagram of 0 bytes; the gate is left as it was.
    pub fn set_control_reserve(&mut self, reserve: Rate, now: u64) -> Result<(), GateError> {
        let policy = RatePolicy::of_reserve(&reserve, self.max_datagram);
        policy
            .validate(self.max_datagram)
            .map_err(GateError::InvalidRatePolicy)?;
        self.control = Some(RateLimiter::new(policy, now));
        Ok(())
    }

    /// The control bucket's policy; `None` without a reserve.
    #[must_use]
    pub fn control_policy(&self) -> Option<RatePolicy> {
        self.control.as_ref().map(RateLimiter::policy)
    }

    /// Whole message tokens the control bucket holds; `None` without a
    /// reserve.
    #[must_use]
    pub fn control_message_tokens(&self) -> Option<u64> {
        self.control.as_ref().map(RateLimiter::message_tokens)
    }

    /// Whole byte tokens the control bucket holds; `None` without a
    /// reserve.
    #[must_use]
    pub fn control_byte_tokens(&self) -> Option<u64> {
        self.control.as_ref().and_then(RateLimiter::byte_tokens)
    }

    /// Charges a frame of `frame_type` and `length` bytes the sender's
    /// control budget is about to send, at the clock time of the last
    /// [`Self::set_now`] (R-CORE-21). A control frame is a whole message:
    /// one message token and its length in byte tokens. Cancel and resolve
    /// traffic pays from the control bucket alone and, once it is empty,
    /// waits ([`ControlAdmission::Held`]): it never borrows the
    /// publication's tokens, so ordinary traffic keeps its policy and
    /// control traffic never goes past the reserve. Without a reserve it
    /// pays from the publication's bucket, and without either it is not
    /// rate limited. Any other frame is [`ControlAdmission::NotControl`]
    /// and charges nothing. Constant time, allocation free.
    pub fn admit_control(&mut self, frame_type: FrameType, length: u64) -> ControlAdmission {
        if TrafficClass::of(frame_type) != TrafficClass::Control {
            return ControlAdmission::NotControl;
        }
        let bucket = match (&mut self.control, &mut self.limiter) {
            (Some(control), _) => Some(control),
            (None, publication) => publication.as_mut(),
        };
        if bucket.is_none_or(|bucket| bucket.try_admit_datagram(length, 1)) {
            ControlAdmission::Admitted
        } else {
            bump(&mut self.counts.control_held, &mut self.counts.overflows);
            ControlAdmission::Held
        }
    }

    /// Its bucket as if empty at `since` and refilled to `now`, keeping its
    /// policy: a reincarnation's gate, which never buys a new burst and has
    /// earned what its handles' copies have since the reincarnation began
    /// (R-CORE-21). A `since` past `now` earns nothing until `now` passes
    /// it.
    pub fn empty_bucket_since(&mut self, since: u64, now: u64) {
        if let Some(limiter) = &mut self.limiter {
            let mut empty = RateLimiter::empty(limiter.policy(), since);
            empty.refill_at(now);
            *limiter = empty;
        }
    }

    /// Reads the publication's rate policy changes from `slot`, at word 0
    /// (`karyos_sys::rate_policy_slot`), from the next [`Self::set_now`].
    pub fn set_policy_slot(&mut self, slot: Arc<dyn SharedWords>) {
        self.policy = Some(PolicySlot {
            words: slot,
            sequence: 0,
            version: 0,
        });
    }

    /// The version of the published rate policy the gate applies: 0 for
    /// the policy it was built with, or for none. A version it refused is
    /// applied as the stricter of it and the policy in force, so it is
    /// this version too.
    #[must_use]
    pub fn policy_version(&self) -> u64 {
        self.policy.as_ref().map_or(0, |slot| slot.version)
    }

    /// What the agent reads of the gate's rate limiters (R-CORE-40,
    /// karyos#741), in the order of the rate cells of
    /// `crate::agents::PUBLICATION_CELLS`: which buckets exist
    /// ([`RATE_LIMITERS_PUBLICATION`] and the other bits), the policy
    /// version ([`Self::policy_version`]), the publication's message rate
    /// and burst, its byte rate and burst, its refusals, then the control
    /// bucket's four rates and bursts and its refusals. Each bucket's
    /// refusals are what it held back: `GateCounts::rate_held`, and
    /// `GateCounts::control_held` in the bucket control frames spend, the
    /// publication's without a reserve ([`Self::admit_control`]). A bucket
    /// that does not exist reads 0 throughout, and its bit says so: a 0 is
    /// never taken for "refused nothing" without it. `None` for a sum past
    /// `u64::MAX`, whose cell keeps its last value. Reads of fields already
    /// held: no allocation, for the sender's duty cycle.
    #[must_use]
    pub fn rate_cells(&self) -> [Option<u64>; RATE_CELLS] {
        let publication = self.limiter.as_ref().map(RateLimiter::policy);
        let control = self.control_policy();
        let bits = [
            (publication.is_some(), RATE_LIMITERS_PUBLICATION),
            (
                publication.is_some_and(|policy| policy.bytes.is_some()),
                RATE_LIMITERS_PUBLICATION_BYTES,
            ),
            (control.is_some(), RATE_LIMITERS_CONTROL),
            (
                control.is_some_and(|policy| policy.bytes.is_some()),
                RATE_LIMITERS_CONTROL_BYTES,
            ),
        ]
        .into_iter()
        .fold(0, |bits, (set, bit)| if set { bits | bit } else { bits });
        let rates = |policy: Option<RatePolicy>| {
            let bytes = policy.and_then(|policy| policy.bytes);
            [
                policy.map_or(0, |policy| policy.messages.per_second),
                policy.map_or(0, |policy| policy.messages.burst),
                bytes.map_or(0, |bytes| bytes.per_second),
                bytes.map_or(0, |bytes| bytes.burst),
            ]
        };
        let [p0, p1, p2, p3] = rates(publication);
        let [c0, c1, c2, c3] = rates(control);
        let counts = &self.counts;
        let (publication_refusals, control_refusals) = if control.is_some() {
            (Some(counts.rate_held), counts.control_held)
        } else {
            (counts.rate_held.checked_add(counts.control_held), 0)
        };
        [
            Some(bits),
            Some(self.policy_version()),
            Some(p0),
            Some(p1),
            Some(p2),
            Some(p3),
            publication_refusals,
            Some(c0),
            Some(c1),
            Some(c2),
            Some(c3),
            Some(control_refusals),
        ]
    }

    /// Records a datagram committed to `lane`'s queue, at its tail, in both
    /// `sender` ([`LaneSender::staged`]) and the gate.
    ///
    /// # Errors
    ///
    /// See [`GateStageError`]; nothing is recorded on error.
    pub fn stage(
        &mut self,
        sender: &mut LaneSender,
        lane: usize,
        staged: Staged,
        head: GateHead,
    ) -> Result<(), GateStageError> {
        let state = self
            .lanes
            .get_mut(lane)
            .ok_or(GateStageError::UnknownLane { lane })?;
        let ring = state
            .heads
            .first()
            .ok_or(GateStageError::UnknownLane { lane })?;
        if ring.len() >= state.bound {
            return Err(GateStageError::Full { lane });
        }
        if sender.pending(lane) != Some(ring.len()) {
            return Err(GateStageError::OutOfStep { lane });
        }
        sender
            .staged(lane, staged)
            .map_err(GateStageError::Sender)?;
        state.record(0, staged.ticket, head);
        Ok(())
    }

    /// Records a copy committed to `lane`'s queue on `route`, at its tail,
    /// in both `sender` ([`RoutedLaneSender::staged`]) and the gate.
    ///
    /// # Errors
    ///
    /// See [`GateStageError`]; nothing is recorded on error.
    pub fn stage_copy(
        &mut self,
        sender: &mut RoutedLaneSender,
        lane: usize,
        route: usize,
        copy: RoutedStaged,
        head: GateHead,
    ) -> Result<(), GateStageError> {
        let state = self
            .lanes
            .get_mut(lane)
            .ok_or(GateStageError::UnknownLane { lane })?;
        let ring = state
            .heads
            .get(route)
            .ok_or(GateStageError::UnknownLane { lane })?;
        if ring.len() >= state.bound {
            return Err(GateStageError::Full { lane });
        }
        if sender.pending(lane, route) != Some(ring.len()) {
            return Err(GateStageError::OutOfStep { lane });
        }
        sender
            .staged(lane, route, copy)
            .map_err(GateStageError::Sender)?;
        state.record(route, copy.staged.ticket, head);
        Ok(())
    }

    /// Whether `lane` has a copy on `route`, or one of unknown exposure there.
    pub(crate) fn holds(&self, lane: usize, route: usize) -> bool {
        self.lanes.get(lane).is_some_and(|state| {
            state
                .heads
                .get(route)
                .is_some_and(|heads| !heads.is_empty())
                || state.unknown.get(route).is_some_and(|unknown| *unknown > 0)
        })
    }

    /// Gives `lane` a new `queue` in `sender` ([`LaneSender::reopen`]),
    /// after an endpoint reset or a queue close: both records go, and the
    /// tokens reserved for a head come back unless it was exposed: then it may
    /// have left. `rewound`: the lane reads again from its registered
    /// position, so what the reset returned unexposed is staged again.
    pub fn reopen(
        &mut self,
        sender: &mut LaneSender,
        lane: usize,
        queue: TxQueueId,
        rewound: bool,
    ) {
        sender.reopen(lane, queue);
        self.drop_route(lane, 0, rewound);
    }

    /// [`GuardGate::reopen`] for `lane` on one `route` of `sender`
    /// ([`RoutedLaneSender::reopen`]): that route's records go; a position
    /// another route still holds keeps its charge. `rewound` as for
    /// [`GuardGate::reopen`]: no other live route held the lane's copies.
    pub fn reopen_route(
        &mut self,
        sender: &mut RoutedLaneSender,
        lane: usize,
        route: usize,
        queue: TxQueueId,
        rewound: bool,
    ) {
        sender.reopen(lane, route, queue);
        self.drop_route(lane, route, rewound);
    }

    fn drop_route(&mut self, lane: usize, route: usize, rewound: bool) {
        let Some(state) = self.lanes.get_mut(lane) else {
            return;
        };
        let State {
            heads,
            charges,
            unknown,
            headers,
            aborting,
            frontier,
            ..
        } = state;
        if let Some(ring) = heads.get_mut(route) {
            while let Some(entry) = ring.pop_front() {
                // An exposure the reset cut short may have reached the wire,
                // even when the rewind sends it again.
                // Then its tokens stay, and what sends it again takes none.
                let GateHead { start, end, .. } = entry.head;
                let fate = if entry.exposed {
                    frontier.unpaid.take(start, end);
                    // Not `may_have_left`: another path can still submit it.
                    frontier.left_hi = frontier.left_hi.max(end);
                    Fate::MaybeSent
                } else {
                    Fate::Unsent
                };
                if let Some(charge) = settle(&mut self.limiter, charges, end, entry.exposed, fate) {
                    frontier.decided(&charge, aborting.is_some(), rewound);
                }
            }
        }
        // The reset settled every item of the old queue.
        if let Some(unknown) = unknown.get_mut(route) {
            *unknown = 0;
        }
        if let Some(header) = headers.get_mut(route) {
            *header = false;
        }
    }

    /// `index`'s incarnation aborts for good, once, with `cause`; the
    /// tokens of its heads that were not exposed, which will never be sent,
    /// come back. A head exposed and not reported yet may have left, so it
    /// keeps its charge: its report, or what takes it back, decides
    /// (karyos#1736; ADR-0151, section 6).
    fn abort(&mut self, index: usize, cause: AbortCause) {
        if let Some(state) = self.lanes.get_mut(index)
            && state.aborting.is_none()
        {
            state.aborting = Some(cause);
            for charge in &mut state.charges {
                let end = charge.head.end;
                let exposed = state
                    .heads
                    .iter()
                    .flatten()
                    .any(|entry| entry.exposed && entry.head.end == end);
                if !charge.sent && !exposed {
                    refund(&mut self.limiter, charge);
                }
            }
            bump(&mut self.counts.aborted, &mut self.counts.overflows);
        }
    }

    /// The guard is no longer `index`'s open epoch: the incarnation aborts,
    /// and an observed epoch above the applied one is published once, with
    /// the last positions submitted per lane.
    ///
    /// It is published by the between gates step, once the reports of the flush that
    /// asked were read: one of them can say that a copy denied here left all the
    /// same (karyos#1746).
    fn apply_close(&mut self, index: usize, observed: Option<GuardState>) {
        self.guard_closed = true;
        self.abort(index, AbortCause::Guard);
        if let Some(observed) = observed
            && observed.epoch > self.applied
        {
            self.applied = observed.epoch;
            self.unpublished = true;
            bump(&mut self.counts.applied, &mut self.counts.overflows);
        }
    }

    /// Backend work in flight: heads exposed and not yet left, and heads
    /// that left unproven (or whose report contradicted the record) until the
    /// epoch of their queues is over (DN-7), on every route: a reopen shows it,
    /// and so does what the endpoint proved without one. The repairs, header-only
    /// frames and controls without a conclusive report count as well, a
    /// control until its queue is closed (karyos#1734). `None` only past `u64`,
    /// which would take 2^64 unresolved reports.
    ///
    /// The count errs high, never low: the matching prefix of a
    /// contradicted exposure, a permitted head the backend keeps pending,
    /// and a head marked exposed in a batch cut short all count until they
    /// leave or that epoch is over. After those, only its end makes a close
    /// effective.
    #[must_use]
    pub fn in_flight(&self) -> Option<u64> {
        let departed = self
            .seats
            .as_ref()
            .map_or(Some(0), seats::Seats::departed)?;
        let controls = self.controls.iter().flatten();
        let apart = controls
            .map(|(count, _)| *count)
            .try_fold(departed, u64::checked_add)?;
        self.lanes.iter().try_fold(apart, |total, state| {
            state
                .heads
                .iter()
                .zip(&state.unknown)
                .try_fold(total, |total, (ring, unknown)| {
                    let exposed = ring.iter().filter(|entry| entry.exposed).count();
                    u64::try_from(exposed)
                        .ok()?
                        .checked_add(*unknown)?
                        .checked_add(total)
                })
        })
    }

    /// Whether DATA, a repair or a header-only frame is in flight on `path`; those of
    /// every destination, also a removed one, are on the first.
    pub(crate) fn data_in_flight(&self, path: usize) -> bool {
        let seated = self.seats.is_some();
        let departed = self.seats.as_ref().map_or(Some(0), seats::Seats::departed);
        (path == 0 && departed != Some(0))
            || self.lanes.iter().any(|state| {
                let routes = state.heads.iter().zip(&state.unknown).enumerate();
                routes
                    .filter(|(route, _)| if seated { path == 0 } else { *route == path })
                    .any(|(_, (ring, unknown))| {
                        *unknown > 0 || ring.iter().any(|head| head.exposed)
                    })
            })
    }

    /// The epoch of the controls in flight on `path`.
    pub(crate) fn controls_epoch(&self, path: usize) -> Option<BackendEpoch> {
        let controls = self.controls.get(path).copied().flatten();
        controls.map(|(_, epoch)| epoch)
    }

    /// Publishes the applied epoch, the submitted positions and the work in
    /// flight, whole (the cell's sequence lock).
    pub(crate) fn publish(&mut self) {
        self.unpublished = false;
        // An unreachable overflow reports the most work in flight, which
        // never reads as drained.
        let in_flight = self.in_flight().unwrap_or(u64::MAX);
        self.published_in_flight = in_flight;
        let positions = self.resolved_positions();
        self.published_positions = positions;
        let applied = Applied {
            epoch: self.applied,
            positions,
            in_flight,
        };
        if let Some(seats) = &mut self.seats {
            seats.publish(applied, &self.lanes);
        } else {
            self.cell.publish(applied);
        }
    }

    /// A probe or check found the guard closed for a lane that was not
    /// aborting yet: one denial, then the close.
    fn deny_guard(&mut self, index: usize, observed: Option<GuardState>) {
        bump(&mut self.counts.guard_denied, &mut self.counts.overflows);
        self.apply_close(index, observed);
    }

    /// A sender fault on `index`: counted, and terminal for the lane.
    fn fault(&mut self, index: Option<usize>) -> GateDecision {
        bump(&mut self.counts.faults, &mut self.counts.overflows);
        if let Some(index) = index {
            self.abort(index, AbortCause::Fault);
        }
        GateDecision::Deny
    }

    /// The between gates step (`quantstratum-docs:
    /// karyos/design/driver-network-agents.md`, 3.1 step 10 and 6.1): once
    /// per sender cycle, even when nothing was flushed, so a close becomes
    /// effective with no pending traffic. A guard that is no longer a lane's
    /// open epoch aborts that incarnation and publishes the applied epoch,
    /// as a denied exposure does; nothing is exposed here.
    pub fn between_gates(&mut self) {
        let observed = self.load();
        for index in 0..self.lanes.len() {
            let Some(state) = self.lanes.get(index) else {
                continue;
            };
            let open = observed
                == Some(GuardState {
                    epoch: state.epoch,
                    open: true,
                });
            if !open {
                self.apply_close(index, observed);
            }
        }
        // The walker's frontier, every cycle it changed, close or not.
        self.publish_frontiers(None);
        // Once a close is applied, the acknowledgement watches its work
        // drain: a changed in-flight count or position is published again.
        if self.applied > 0
            && (self.unpublished
                || self.in_flight() != Some(self.published_in_flight)
                || self.seats.as_ref().is_some_and(seats::Seats::rows_changed)
                || self.resolved_positions() != self.published_positions)
        {
            self.publish();
        }
    }

    /// The guard's state from one Acquire load; a corrupt word reads as
    /// `None`, which no epoch admits.
    /// Makes this a managed guard's gate (karyos#683; `quantstratum-docs:
    /// karyos/design/replicated-guards-delivery.md` §4): every check and
    /// probe then also reads the lease cell with the word, in one sequenced
    /// read, and passes only with the latch clear and the clock of the last
    /// [`GuardGate::set_now`] before the cutoff. A refusal of the lease
    /// alone denies without aborting the lane: the latch that follows
    /// closes the word, and the word's rule aborts it then.
    ///
    /// Each check reads the host clock afresh and compares it with the
    /// cutoff, and the backend reports each handoff
    /// ([`SenderGate::handed_over`]): one that returns at or past the
    /// batch's cutoff or longer than `handoff_bound` (the declared `σ`)
    /// after that reading, or whose times could not be read, is a late
    /// exposure. The gate then exposes nothing more and reports it in the
    /// lease cell, for the driver to latch (stage 2b).
    pub fn set_lease(
        &mut self,
        lease: Option<Arc<karyos_sys::guard_lease::LeaseCell>>,
        handoff_bound: u64,
    ) {
        self.lease = lease;
        self.handoff.bound = handoff_bound;
    }

    /// Tests: `from` to `to` of `lane` has not provably left, as when the
    /// backend dropped it.
    #[cfg(test)]
    pub(crate) fn note_unsent(&mut self, lane: usize, (from, to): (u64, u64)) {
        if let Some(state) = self.lanes.get_mut(lane) {
            state.frontier.unsent.ranges = vec![(from, to)];
        }
    }

    /// Tests: the clock a managed gate's check reads.
    #[cfg(test)]
    pub(crate) fn set_lease_clock(&mut self, clock: fn() -> u64) {
        self.handoff.clock = clock;
    }

    /// Whether a managed guard's lease holds `lane` back now: latched, past
    /// its cutoff, or not read whole (karyos#683). A gate without a lease
    /// holds nothing back. Repairs, which do not pass this gate's check,
    /// read it before they run (design §4: every send and every retry).
    #[must_use]
    pub fn lease_holds(&self, lane: usize) -> bool {
        self.lease.is_some()
            && (self.handoff.breached
                || self
                    .lanes
                    .get(lane)
                    .is_none_or(|state| !self.lease_admits(state.epoch)))
    }

    /// Whether the lease, if any, admits open epoch `epoch` now: the word
    /// still at it, the latch clear, the clock before the cutoff. A read
    /// that overlaps the driver's write refuses. "Now" is the cycle's
    /// timestamp, from the last [`GuardGate::set_now`]: the exposure itself
    /// is bounded from the fresh clock reading of [`SenderGate::check`]
    /// (stage 2b, design §4); this one only stops a cycle from offering
    /// work.
    fn lease_admits(&self, epoch: u64) -> bool {
        self.lease.as_ref().is_none_or(|lease| {
            lease
                .read_with(|| self.word.load_acquire(0))
                .is_some_and(|read| read.admits(epoch, self.now))
        })
    }

    fn load(&mut self) -> Option<GuardState> {
        match guard::load_in(&*self.word, 0) {
            Ok(state) => Some(state),
            Err(_) => {
                bump(&mut self.counts.corrupt, &mut self.counts.overflows);
                None
            }
        }
    }
}

impl State {
    /// Records a staged copy on `route` and its position.
    fn record(&mut self, route: usize, ticket: TxTicket, head: GateHead) {
        // Read again after a reset: it was paid for already.
        let paid = self.frontier.unpaid.taken(head.start, head.end);
        if let Some(ring) = self.heads.get_mut(route) {
            ring.push_back(Head {
                head,
                ticket,
                exposed: false,
                bounds: None,
                own: false,
            });
        }
        // Copies of one position are staged together on every route, in
        // position order: a held position is at the back or not held.
        match self.charges.back_mut() {
            Some(charge) if charge.head.end == head.end => {
                if let Some(holders) = charge.holders.checked_add(1) {
                    charge.holders = holders;
                }
            }
            _ => self.charges.push_back(Charge::new(head, paid)),
        }
        self.frontier.staged(&head);
    }
}

impl SenderGate for GuardGate {
    fn handed_over(&mut self, handoff: karyos_io::backend::Handoff) {
        self.judge_handoff(handoff);
    }

    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        bump(&mut self.counts.checks, &mut self.counts.overflows);
        // The lane the sender said it flushes; without one the exposure
        // cannot be placed.
        let Some(index) = self.flushing.take() else {
            return self.fault(None);
        };
        if self.lanes.get(index).is_none() {
            return self.fault(None);
        }
        if !self.open_now(index) {
            return GateDecision::Deny;
        }
        // Each candidate must be its route's next head, in order; the
        // prefix whose tokens are reserved is permitted.
        let limiter = &mut self.limiter;
        let Some(state) = self.lanes.get_mut(index) else {
            return self.fault(None);
        };
        let State { heads, charges, .. } = state;
        let seats = &mut self.seats;
        let ring = candidate.tokens.first().and_then(|first| {
            let next = |ring: &&mut VecDeque<Head>| {
                ring.front().is_some_and(|entry| entry.head.token == *first)
            };
            match seats {
                Some(seats) => heads.get_mut(seats.at()).filter(next),
                None => heads.iter_mut().find(next),
            }
        });
        let Some(ring) = ring else {
            return self.fault(Some(index));
        };
        if candidate.tokens.len() > ring.len() {
            return self.fault(Some(index));
        }
        let mut permitted: u16 = 0;
        let mut mismatch = false;
        let mut held = false;
        for (entry, token) in ring.iter_mut().zip(candidate.tokens) {
            if entry.head.token != *token {
                mismatch = true;
                break;
            }
            let Some(charge) = charges
                .iter_mut()
                .find(|charge| charge.head.end == entry.head.end)
            else {
                mismatch = true;
                break;
            };
            if !(charge.charged || charge.exempt) {
                // Charged only when a bucket took its tokens: a position a
                // gate with no rate let through is exempt, never refunded
                // into a bucket it adopts later nor charged for another
                // route's copy (R-CORE-21).
                match limiter.as_mut() {
                    None => charge.exempt = true,
                    Some(limiter) => {
                        let end = charge.head.end;
                        let behind = seats.as_ref().is_some_and(|seats| seats.behind(index, end));
                        let waits = (self.repair_waits || behind) && !charge.is_paid(limiter);
                        if waits || !charge.pay(limiter) {
                            if let Some(seats) = seats {
                                seats.wait(index, end);
                            }
                            held = true;
                            break;
                        }
                        if let Some(seats) = seats {
                            seats.paid(index, end);
                        }
                    }
                }
            }
            entry.exposed = true;
            let Some(next) = permitted.checked_add(1) else {
                break;
            };
            permitted = next;
        }
        if mismatch {
            // Nothing of a contradicted exposure goes out.
            return self.fault(Some(index));
        }
        if held {
            bump(&mut self.counts.rate_held, &mut self.counts.overflows);
        }
        let Some(count) = NonZeroU16::new(permitted) else {
            return GateDecision::Deny;
        };
        self.permitted = true;
        GateDecision::Permit { count }
    }
}

impl GuardGate {
    /// The guard's part of a check: whether `index` may expose now, by a
    /// fresh load of the word and, for a managed guard, of its lease.
    fn open_now(&mut self, index: usize) -> bool {
        let observed = self.load();
        let Some(state) = self.lanes.get(index) else {
            return false;
        };
        if state.aborting.is_some() {
            return false;
        }
        let open = observed
            == Some(GuardState {
                epoch: state.epoch,
                open: true,
            });
        if !open {
            self.deny_guard(index, observed);
            return false;
        }
        // A managed guard's lease, on a fresh clock reading: the word still
        // at the lane's epoch (I11), unlatched, before the cutoff, and no
        // late exposure reported by this gate (karyos#683).
        let epoch = state.epoch;
        self.lease_open(epoch)
    }

    /// Whether the lease, if any, permits an exposure at `epoch` now: the time that
    /// it was compared with is what the handoff is measured from.
    fn lease_open(&mut self, epoch: u64) -> bool {
        let Some(lease) = self.lease.as_ref() else {
            return true;
        };
        let now = (self.handoff.clock)();
        let read = lease.read_with(|| self.word.load_acquire(0));
        match read.filter(|read| read.admits(epoch, now)) {
            Some(read) if !self.handoff.breached => {
                self.handoff.checked = read.cutoff.map(|cutoff| Checked { at: now, cutoff });
                true
            }
            _ => false,
        }
    }

    /// The check of what goes past the lanes and takes no tokens, for `lane`: a
    /// repeated repair, a heartbeat or an EOS. The one of a first send, without the
    /// rate (karyos#1735).
    pub(crate) fn check_lane(&mut self, lane: usize) -> bool {
        bump(&mut self.counts.checks, &mut self.counts.overflows);
        self.open_now(lane)
    }

    /// The same for a control, which is of the whole publication: every lane has to
    /// be open. It applies no close: the next check of a lane does.
    pub(crate) fn check_publication(&mut self) -> bool {
        bump(&mut self.counts.checks, &mut self.counts.overflows);
        let mut epochs = self.lanes.iter().map(|state| state.epoch);
        let Some(epoch) = epochs.next() else {
            return false;
        };
        let same = epochs.all(|other| other == epoch);
        let open = same && !self.guard_closed;
        open && self.load() == Some(GuardState { epoch, open: true }) && self.lease_open(epoch)
    }

    /// Whether the gate holds back what goes past the lanes, a SETUP or an ERR, by
    /// the word now and the lease as of the last [`GuardGate::set_now`]. It is for
    /// planning: the exposure is checked again ([`GuardGate::check_publication`]).
    /// It applies nothing.
    pub(crate) fn withholds(&self) -> bool {
        self.guard_closed
            || self.handoff.breached
            || self.lanes.iter().any(|state| {
                let open = GuardState {
                    epoch: state.epoch,
                    open: true,
                };
                guard::load_in(&*self.word, 0) != Ok(open) || !self.lease_admits(state.epoch)
            })
    }

    /// The part of `lane` that `from` to `to` touches and that has not
    /// provably left (karyos#1635): a repair there may be a first exposure.
    /// `None`: everything in it was sent, and its repair is a repeat.
    ///
    /// Over several destinations all of it is taken for a first exposure, also what
    /// is proven for the one served: that is stricter than it has to be, as ADR-0151,
    /// 3.8 allows. What left to another one proves nothing for it (1.3).
    pub(crate) fn unsent(&self, lane: usize, from: u64, to: u64) -> Option<(u64, u64)> {
        if self.seats.is_some() {
            return Some((from, to));
        }
        self.lanes.get(lane)?.frontier.unsent.find(from, to)
    }

    /// The part of it that the rate was not paid for (karyos#1664). `None`:
    /// a repair that may be a first exposure takes no tokens, also when a
    /// staged copy that covers it holds tokens and has no result yet.
    pub(crate) fn unpaid(&self, lane: usize, from: u64, to: u64) -> Option<(u64, u64)> {
        let state = self.lanes.get(lane)?;
        let found = state.frontier.unpaid.find(from, to)?;
        let covered = state
            .charges
            .iter()
            .any(|charge| charge.charged && charge.head.start <= from && to <= charge.head.end);
        (!covered).then_some(found)
    }

    /// `lane` is read from `start` on: what lies between there and the first
    /// datagram staged is a gap, and this gate sent nothing below it.
    pub(crate) fn start_at(&mut self, lane: usize, start: u64) {
        if let Some(state) = self.lanes.get_mut(lane) {
            state.frontier.next = start;
            if let Some(proof) = &mut state.frontier.proof {
                proof.start_at(start);
            }
            state.frontier.unsent.read(start);
            state.frontier.unpaid.read(start);
        }
    }

    /// Every receiver of `lane` consumed up to `position`, or nothing below
    /// it is retained: no repair is asked for there.
    pub(crate) fn consumed(&mut self, lane: usize, position: u64) {
        if let Some(state) = self.lanes.get_mut(lane) {
            state.frontier.unsent.take(0, position);
            state.frontier.unpaid.take(0, position);
        }
    }

    /// A round of repairs ended, or they were cancelled: whether one still
    /// waits for the rate, also one that the round did not come to.
    ///
    /// Over several destinations this ends the repairs of the one served, and
    /// [`GuardGate::end_repair_round`] ends the round.
    pub(crate) fn end_repairs(&mut self, waits: bool) {
        match &mut self.seats {
            Some(seats) if waits => {
                seats.wait_to_repair();
                self.repair_waits = true;
            }
            Some(_) => {}
            None => self.repair_waits = waits,
        }
    }

    /// Whether the gate can note a repair of `from` to `to` as sent. If not,
    /// it waits until the lane has fewer unsent ranges: the ones asked for
    /// from their start end first.
    pub(crate) fn can_note(&self, lane: usize, from: u64, to: u64) -> bool {
        self.lanes.get(lane).is_some_and(|state| {
            let LaneFrontier { unsent, unpaid, .. } = &state.frontier;
            unsent.can_take(from, to) && unpaid.can_take(from, to)
        })
    }

    /// A repair of `from` to `to` `left`, or may have: the next one takes no
    /// tokens, and is checked all the same unless this one left.
    ///
    /// The repair and a staged copy pay once between them. A copy that covers
    /// the repair and holds tokens paid for it, so they stay even if the copy
    /// never leaves. A copy that the repair covers and that has not paid yet
    /// takes none, and gets back what it took in advance.
    pub(crate) fn repaired(&mut self, lane: usize, (from, to): (u64, u64), left: bool) {
        self.repaired_at_seat(lane, to, left);
        if let Some(state) = self.lanes.get_mut(lane) {
            state.frontier.unpaid.take(from, to);
            for charge in &mut state.charges {
                let GateHead { start, end, .. } = charge.head;
                if charge.charged {
                    charge.sent |= start <= from && to <= end;
                } else if from <= start && end <= to {
                    refund(&mut self.limiter, charge);
                    charge.exempt = true;
                }
            }
            if left {
                state.frontier.unsent.take(from, to);
            }
        }
    }

    /// The TX half of `route` is gone, and the sender forgets its copies of
    /// `lane` ([`RoutedLaneSender::forget`]). One that was exposed and has no
    /// result may have been sent, so its charge stays. It may as well not have
    /// been, as when the socket was full, so the gate checks a repair of it as a
    /// first exposure, which takes no tokens.
    ///
    /// The backend can still have it, though, until the epoch of the route's queues
    /// has `ended` for sure: it stays in flight, as one of unknown exposure, and this
    /// is called again until then. An absent half alone proves nothing
    /// (karyos#1758). A header-only frame in doubt closes its queue as long. Its
    /// controls have a route of their own, which can be of a later epoch
    /// ([`GuardGate::controls_reset`]).
    pub(crate) fn route_away(&mut self, lane: usize, route: usize, ended: bool) {
        let Some(state) = self.lanes.get_mut(lane) else {
            return;
        };
        let mut exposed = 0u64;
        for entry in state.heads.get(route).into_iter().flatten() {
            if !entry.exposed {
                continue;
            }
            bump(&mut exposed, &mut self.counts.overflows);
            let GateHead { start, end, .. } = entry.head;
            state.frontier.unpaid.take(start, end);
            state.frontier.left_hi = state.frontier.left_hi.max(end);
            if let Some(charge) = state
                .charges
                .iter_mut()
                .find(|charge| charge.head.end == end)
            {
                charge.sent = true;
                charge.maybe_sent = true;
            }
        }
        if let Some(unknown) = state.unknown.get_mut(route) {
            // Too many to count never read as drained.
            *unknown = if ended {
                0
            } else {
                unknown.saturating_add(exposed)
            };
        }
        if ended && let Some(header) = state.headers.get_mut(route) {
            *header = false;
        }
    }

    /// A repair in `lane` up to `to` may have left on `route`: in flight until a
    /// reset. If it can be a `first` exposure, what it holds is not `Aborted` any
    /// more. Over several destinations [`GuardGate::repaired`] notes both.
    pub(crate) fn repair_uncertain(&mut self, lane: usize, route: usize, to: u64, first: bool) {
        if self.seats.is_some() {
            return;
        }
        if first && let Some(state) = self.lanes.get_mut(lane) {
            // No hole: another path may have proven it.
            state.frontier.left_hi = state.frontier.left_hi.max(to);
        }
        self.uncertain(lane, route);
    }

    /// A header-only frame of `lane` may have left on `route`, or at that seat: in
    /// flight until a reset. It carries nothing, so no message changes. `defied`:
    /// it had not been let through, which is a fault.
    pub(crate) fn header_uncertain(&mut self, lane: usize, route: usize, defied: bool) {
        self.uncertain(lane, route);
        let state = self.lanes.get_mut(lane);
        if let Some(header) = state.and_then(|state| state.headers.get_mut(route)) {
            *header = true;
        }
        if defied {
            let _ = self.fault(Some(lane));
        }
    }

    /// A control that had not been let through is reported as sent: a fault, of no
    /// lane.
    pub(crate) fn control_defied(&mut self) {
        let _ = self.fault(None);
    }

    fn uncertain(&mut self, lane: usize, route: usize) {
        let state = self.lanes.get_mut(lane);
        if let Some(count) = state.and_then(|state| state.unknown.get_mut(route)) {
            bump(count, &mut self.counts.overflows);
        }
    }

    /// Whether something of `lane` may have left on `route`, or at that seat, and
    /// only a reset ends it: until then no header-only frame follows it.
    pub(crate) fn in_doubt(&self, lane: usize, route: usize) -> bool {
        self.lanes
            .get(lane)
            .and_then(|state| state.unknown.get(route))
            .is_some_and(|count| *count > 0)
    }

    /// Whether a header-only frame of `lane` may have left on `route`, or at that
    /// seat, and only a reset ends it: the backend may still take datagrams on that
    /// queue, and the frame may still be ahead of them. So no DATA is staged there.
    pub(crate) fn header_in_doubt(&self, lane: usize, route: usize) -> bool {
        self.lanes
            .get(lane)
            .and_then(|state| state.headers.get(route))
            .is_some_and(|header| *header)
    }

    /// `count` controls of the publication may have left on the endpoint of
    /// `path`, in its `epoch`: those in flight there now.
    pub(crate) fn controls_uncertain(&mut self, path: usize, count: u64, epoch: BackendEpoch) {
        if let Some(controls) = self.controls.get_mut(path) {
            *controls = (count > 0).then_some((count, epoch));
        }
    }

    /// Whether a control of the publication may have left on some path.
    pub(crate) fn controls_in_doubt(&self) -> bool {
        self.controls.iter().any(Option::is_some)
    }

    /// The controls of `path` are not in flight any more if `over` says so of the
    /// epoch that they left in.
    pub(crate) fn controls_reset(&mut self, path: usize, over: impl FnOnce(BackendEpoch) -> bool) {
        if let Some(controls) = self.controls.get_mut(path) {
            *controls = controls.filter(|(_, sent)| !over(*sent));
        }
    }

    /// The most messages one datagram may start and still be paid for at
    /// once: the burst. `None` without a rate.
    pub(crate) fn message_burst(&self) -> Option<u64> {
        let limiter = self.limiter.as_ref()?;
        Some(limiter.policy().messages.burst)
    }

    /// Whether the bucket can pay for a repair of what `GuardGate::unsent`
    /// names, of `length` bytes that start `messages` messages. If not, first
    /// sends that take tokens wait until a round of repairs ends and none waits
    /// ([`GuardGate::end_repairs`]).
    pub(crate) fn affords_repair(&mut self, length: u64, messages: u64) -> bool {
        // Another destination's repair waits already: it keeps its turn.
        if self.seats.as_ref().is_some_and(seats::Seats::behind_repair) {
            return false;
        }
        let affordable = self
            .limiter
            .as_ref()
            .is_none_or(|limiter| limiter.admits_datagram(length, messages));
        if !affordable {
            if let Some(seats) = &mut self.seats {
                seats.wait_to_repair();
            }
            self.repair_waits = true;
            bump(&mut self.counts.rate_held, &mut self.counts.overflows);
        }
        affordable
    }

    /// The check of a first send for one copy of such a repair, at its
    /// exposure: the word, the lease and, unless a copy `paid`, the rate.
    pub(crate) fn check_repair(
        &mut self,
        lane: usize,
        (length, messages): (u64, u64),
        paid: &mut bool,
    ) -> bool {
        if !self.check_lane(lane) {
            return false;
        }
        if !*paid && let Some(limiter) = self.limiter.as_mut() {
            *paid = limiter.try_admit_datagram(length, messages);
            return *paid;
        }
        true
    }

    /// A first send on `route` that the gate had not let through may have left.
    fn note_defied(&mut self, route: usize) {
        let endpoint = if self.seats.is_some() { 0 } else { route };
        if let Some(defied) = self.defied.get_mut(endpoint) {
            *defied = true;
        }
    }

    /// The routes where a first send may have left that the gate had not let
    /// through, since the last call: it was reported so, or its reports contradict
    /// each other. Only a reset of their endpoints proves what became of it.
    pub(crate) fn take_defied(&mut self) -> [bool; MAX_ROUTES] {
        std::mem::take(&mut self.defied)
    }

    /// A repair in `lane` up to `to` that the gate had not let through on `route`
    /// was reported as one that left, or its reports contradict each other: a fault,
    /// which ends the lane. It is in flight until a reset, which over several
    /// destinations [`GuardGate::repaired`] noted.
    pub(crate) fn repair_defied(&mut self, lane: usize, route: usize, to: u64) {
        if self.seats.is_none()
            && let Some(state) = self.lanes.get_mut(lane)
        {
            // No hole: what it repeats may be proven by a first send.
            state.frontier.left_hi = state.frontier.left_hi.max(to);
            if let Some(count) = state.unknown.get_mut(route) {
                bump(count, &mut self.counts.overflows);
            }
        }
        let _ = self.fault(Some(lane));
    }

    /// Gives back what [`GuardGate::check_repair`] charged a repair no copy
    /// of which left.
    pub(crate) fn refund_repair(&mut self, length: u64, messages: u64) {
        if let Some(limiter) = self.limiter.as_mut() {
            limiter.refund_datagram(length, messages);
        }
    }

    /// A managed gate's handoff (design §4): a late one stops the gate and
    /// is reported in the lease cell. It is measured from the reading of its
    /// check, so a sender held between the two is seen (karyos#1699). The
    /// backend's own `t0` has to lie between that reading and `t1`, a
    /// consistency check: times that fail it bound nothing. It does not prove
    /// that they are of one clock.
    fn judge_handoff(&mut self, handoff: karyos_io::backend::Handoff) {
        let (Some(lease), Some(checked)) = (self.lease.as_ref(), self.handoff.checked.take())
        else {
            return;
        };
        let late = match (handoff.t0, handoff.t1) {
            (Some(t0), Some(t1)) => {
                t1 >= checked.cutoff
                    || !(checked.at..=t1).contains(&t0)
                    || t1
                        .checked_sub(checked.at)
                        .is_none_or(|took| took > self.handoff.bound)
            }
            _ => true,
        };
        if late {
            self.handoff.breached = true;
            lease.report_breach(karyos_sys::guard_lease::Breach {
                t0: checked.at,
                t1: handoff.t1.unwrap_or(u64::MAX),
                cutoff: checked.cutoff,
            });
        }
    }

    /// Whether a late exposure stopped this gate.
    #[must_use]
    pub const fn breached(&self) -> bool {
        self.handoff.breached
    }
}

impl LaneGate for GuardGate {
    fn admits(&mut self, lane: usize) -> bool {
        let Some(state) = self.lanes.get(lane) else {
            return false;
        };
        // An aborting lane stays ineligible; its denial was counted once.
        if state.aborting.is_some() {
            return false;
        }
        let epoch = state.epoch;
        // The probe asks the gate's rule, so a lane closed by its guard
        // aborts here as at an exposure (one Acquire load). When the close is
        // published, `apply_close` says.
        let observed = self.load();
        if observed != Some(GuardState { epoch, open: true }) {
            self.deny_guard(lane, observed);
            return false;
        }
        self.lease_admits(epoch)
    }

    fn rate(&mut self, lane: usize, head: Staged) -> HeadRate {
        // With no rate, or no record of the head, its exposure decides.
        let Some(limiter) = self.limiter.as_ref() else {
            return HeadRate::Paid;
        };
        let seat = self.seats.as_ref().map(seats::Seats::at);
        let Some(charge) = self
            .lanes
            .get(lane)
            .and_then(|state| state.charge_of(head.ticket, seat))
        else {
            return HeadRate::Paid;
        };
        if charge.is_paid(limiter) {
            return HeadRate::Paid;
        }
        // Another destination's head waits for the rate: it keeps its turn, as a
        // lane does within one sender (karyos#1644).
        let end = charge.head.end;
        if self
            .seats
            .as_ref()
            .is_some_and(|seats| seats.behind(lane, end))
        {
            return HeadRate::Held;
        }
        // A repair that waits for the rate goes before every first send.
        if !self.repair_waits && charge.payable(limiter) {
            return HeadRate::Payable;
        }
        if let Some(seats) = &mut self.seats {
            seats.wait(lane, end);
        }
        bump(&mut self.counts.rate_held, &mut self.counts.overflows);
        HeadRate::Held
    }

    fn aborting(&self, lane: usize) -> bool {
        self.lanes
            .get(lane)
            .is_some_and(|state| state.aborting.is_some())
    }

    fn flushing(&mut self, lane: usize) {
        self.flushing = Some(lane);
        self.permitted = false;
    }

    fn left(&mut self, lane: usize, staged: Staged, how: Left) {
        let Some(state) = self.lanes.get_mut(lane) else {
            bump(&mut self.counts.faults, &mut self.counts.overflows);
            return;
        };
        let State {
            heads,
            charges,
            unknown,
            lane: publication_lane,
            aborting,
            frontier,
            ..
        } = state;
        // The route whose next head left; with one route, its ring; over several
        // destinations, the ring of the one served.
        let seat = self.seats.as_ref().map(seats::Seats::at);
        let route = seat.or_else(|| {
            heads
                .iter()
                .position(|ring| {
                    ring.front()
                        .is_some_and(|entry| entry.ticket == staged.ticket)
                })
                .or_else(|| (heads.len() == 1).then_some(0))
        });
        let Some((route, entry)) = route.and_then(|route| {
            heads
                .get_mut(route)
                .and_then(VecDeque::pop_front)
                .map(|entry| (route, entry))
        }) else {
            // One route with an empty ring: a report of nothing staged,
            // counted, as before routes.
            if seat.is_none() && heads.len() == 1 {
                bump(&mut self.counts.faults, &mut self.counts.overflows);
                return;
            }
            // Several routes and no route's next head: the records diverged,
            // as a ticket mismatch on one route. Its fate is unknown, so it
            // counts in flight until a reopen, and the lane cannot be trusted
            // any more (#333 review). The same at a destination that has
            // nothing staged.
            if let Some(count) = unknown.get_mut(seat.unwrap_or(0)) {
                bump(count, &mut self.counts.overflows);
            }
            frontier.may_have_left(frontier.staged_hi);
            self.fault(Some(lane));
            return;
        };
        if entry.ticket != staged.ticket {
            // The records diverged: the lane cannot be trusted any more, and
            // the item's fate is unknown, so it stays in flight until a
            // reopen, as an `Unknown` one does. Nothing the lane staged can
            // be trusted as unsent any more. Its charge stays with it.
            if let Some(charge) = settle(
                &mut self.limiter,
                charges,
                entry.head.end,
                true,
                Fate::MaybeSent,
            ) {
                frontier.decided(&charge, aborting.is_some(), false);
            }
            frontier.may_have_left(frontier.staged_hi);
            if let Some(count) = unknown.get_mut(route) {
                bump(count, &mut self.counts.overflows);
            }
            self.fault(Some(lane));
            return;
        }
        // A copy that this gate denied and that is reported as one that left
        // proves nothing, and is a fault.
        let defied = matches!(how, Left::Submitted | Left::Unknown) && !self.permitted;
        let how = if defied { Left::Unknown } else { how };
        let decided = match how {
            Left::Submitted => {
                if let Some(slot) = self.submitted.get_mut(usize::from(publication_lane.get())) {
                    *slot = (*slot).max(entry.head.end);
                }
                // At one of several destinations it proves the datagram for the
                // membership that it was staged for.
                if entry.own
                    && let Some(proof) = &mut frontier.proof
                {
                    proof.prove(route, entry.run());
                    if let Some(seats) = &mut self.seats {
                        seats.note_run();
                    }
                }
                settle(
                    &mut self.limiter,
                    charges,
                    entry.head.end,
                    true,
                    Fate::Submitted,
                )
            }
            // It may have been sent: its charge stays, its position is not
            // counted as submitted, and it stays in flight until a reopen.
            Left::Unknown => {
                if let Some(count) = unknown.get_mut(route) {
                    bump(count, &mut self.counts.overflows);
                }
                settle(
                    &mut self.limiter,
                    charges,
                    entry.head.end,
                    true,
                    Fate::MaybeSent,
                )
            }
            // It left without exposure: not a send. A repair may expose it
            // first, through this gate ([`GuardGate::check_repair`]).
            Left::Returned | Left::Dropped => settle(
                &mut self.limiter,
                charges,
                entry.head.end,
                false,
                Fate::Unsent,
            ),
        };
        let GateHead { start, end, .. } = entry.head;
        if matches!(how, Left::Submitted | Left::Unknown) {
            frontier.unpaid.take(start, end);
            // At once, not with the last copy: the lane can be final before
            // the other destinations' copies were taken back.
            if seat.is_some() {
                frontier.may_have_left(end);
            }
        }
        if how == Left::Unknown {
            frontier.left_hi = frontier.left_hi.max(end);
        }
        // Of unknown exposure, it may as well not have left.
        if how == Left::Submitted {
            frontier.unsent.take(start, end);
        }
        if let Some(charge) = decided {
            frontier.decided(&charge, aborting.is_some(), false);
        }
        if defied {
            self.note_defied(route);
            self.fault(Some(lane));
        }
    }

    fn contradicted(&mut self, lane: usize, staged: Staged) {
        // One that was let through is exposed, so it is in flight already.
        if self.permitted {
            return;
        }
        let seat = self.seats.as_ref().map(seats::Seats::at);
        let Some(state) = self.lanes.get_mut(lane) else {
            return;
        };
        let State {
            heads,
            charges,
            frontier,
            ..
        } = state;
        let found = heads.iter_mut().enumerate().find_map(|(route, ring)| {
            let head = ring.front_mut()?;
            let own = head.ticket == staged.ticket && seat.is_none_or(|seat| seat == route);
            own.then(|| {
                // It was let through before if the socket had no room then. From here
                // on it is in flight as one of unknown exposure, and only as that.
                head.exposed = false;
                (route, head.head.end)
            })
        });
        if let Some((_, end)) = found {
            // This copy alone, not what is staged behind it. No hole by itself:
            // another path can have submitted the datagram.
            frontier.left_hi = frontier.left_hi.max(end);
            if let Some(charge) = charges.iter_mut().find(|charge| charge.head.end == end) {
                charge.sent = true;
                charge.maybe_sent = true;
            }
        } else {
            // The records diverged, as in [`LaneGate::left`].
            frontier.may_have_left(frontier.staged_hi);
        }
        let route = found.map_or(seat.unwrap_or(0), |(route, _)| route);
        if let Some(count) = state.unknown.get_mut(route) {
            bump(count, &mut self.counts.overflows);
        }
        self.note_defied(route);
        self.fault(Some(lane));
    }
}

pub(crate) mod proof;
mod seats;

pub(crate) use proof::Bounds;
use proof::{LaneProof, Phase, Run};
pub(crate) use seats::Ended;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod routed_tests;

#[cfg(test)]
mod seats_tests;
