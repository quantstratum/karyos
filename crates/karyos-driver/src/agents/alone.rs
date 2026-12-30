// SPDX-License-Identifier: Apache-2.0

//! What leaves past the lane senders: repairs, header-only frames and controls.
//! Each is flushed alone, and its report is read here: with a guard in one way for
//! all, without one as each of them always did.
//!
//! A guarded publication's close is effective once nothing that it exposed is
//! still in doubt (`guards-and-abort.md`), so what leaves here counts too
//! (karyos#1734). Only one report, of the datagram's own ticket, settles it.

use std::num::NonZeroU16;

use karyos_io::backend::{
    Exposure, GateDecision, Handoff, PendingCause, SenderGate, TxItemOutcome, TxReport, TxTicket,
};

use crate::guard_gate::GuardGate;

/// What the guard of a datagram that is flushed alone is asked for.
pub(super) enum Check<'a> {
    /// A lane: a repeated repair or a header-only frame.
    Lane(usize),
    /// A lane and its rate: a repair that may be the first exposure of what it
    /// holds.
    First {
        lane: usize,
        /// Its bytes and the messages it starts, as a first send is charged.
        cost: (u64, u64),
        /// It was paid for before, or a copy on an earlier route paid.
        paid: &'a mut bool,
    },
    /// The whole publication: a control.
    Publication,
}

/// The gate of a datagram that is flushed alone. A guard is asked for it with the
/// word and the lease as they are then, and judges its handoff, as for a first send
/// (karyos#1735). Without a guard it is permitted.
pub(super) struct Alone<'a> {
    guard: Option<&'a mut GuardGate>,
    check: Check<'a>,
    permitted: bool,
}

impl<'a> Alone<'a> {
    pub(super) fn new(guard: Option<&'a mut GuardGate>, check: Check<'a>) -> Self {
        Self {
            guard,
            check,
            permitted: false,
        }
    }

    /// It let the datagram through, which may have left then.
    pub(super) const fn permitted(&self) -> bool {
        self.permitted
    }
}

impl SenderGate for Alone<'_> {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        let open = self
            .guard
            .as_deref_mut()
            .is_none_or(|guard| match &mut self.check {
                Check::Lane(lane) => guard.check_lane(*lane),
                Check::First { lane, cost, paid } => guard.check_repair(*lane, *cost, paid),
                Check::Publication => guard.check_publication(),
            });
        let count = u16::try_from(candidate.tokens.len())
            .ok()
            .and_then(NonZeroU16::new);
        match count {
            Some(count) if open => {
                self.permitted = true;
                GateDecision::Permit { count }
            }
            _ => GateDecision::Deny,
        }
    }

    fn handed_over(&mut self, handoff: Handoff) {
        if let Some(guard) = self.guard.as_deref_mut() {
            SenderGate::handed_over(guard, handoff);
        }
    }
}

/// What became of a datagram that was flushed alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fate {
    /// It left.
    Submitted,
    /// It did not leave, and the backend gave it back.
    Returned,
    /// It did not leave, and the queue still has it.
    Pending(PendingCause),
    /// There was no report. Of a guarded one, the gate had not let it through
    /// either, so it did not leave.
    Unreported,
    /// It may have left.
    Uncertain {
        /// The gate had not let it through: the backend contradicts it.
        defied: bool,
    },
}

impl Fate {
    /// What `outcome` says by itself. An unknown exposure defies no gate.
    fn of(outcome: Option<TxItemOutcome>) -> Self {
        match outcome {
            Some(TxItemOutcome::Submitted { .. }) => Self::Submitted,
            Some(TxItemOutcome::Unknown) => Self::Uncertain { defied: false },
            Some(TxItemOutcome::Returned { .. }) => Self::Returned,
            Some(TxItemOutcome::Pending { cause }) => Self::Pending(cause),
            None => Self::Unreported,
        }
    }
}

/// Reads all of `report` after the flush of a guarded publication's datagram with
/// `ticket` alone, which its gate let through if `permitted`.
///
/// One report of that ticket settles it, and none does if it was not let through.
/// Several, another ticket's, none after a permit, or one that says that a denied
/// datagram left are no proof (karyos#1736).
pub(super) fn fate(report: &mut TxReport, ticket: TxTicket, permitted: bool) -> Fate {
    let uncertain = Fate::Uncertain { defied: !permitted };
    let only = report.pop_front();
    let more = report.pop_front().is_some();
    while report.pop_front().is_some() {}
    if more || only.is_some_and(|entry| entry.ticket != ticket) {
        return uncertain;
    }
    match Fate::of(only.map(|entry| entry.outcome)) {
        Fate::Submitted | Fate::Uncertain { .. } if !permitted => uncertain,
        Fate::Unreported if permitted => uncertain,
        settled => settled,
    }
}

/// What all the reports of a datagram without a guard say. Nothing waits for it, so
/// they are taken as they are. A backend gives one; of several, each caller goes by
/// what it always did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Said {
    /// The last one: for a repair.
    pub(super) last: Fate,
    /// One says that it left: for a header-only frame and a control.
    pub(super) submitted: bool,
    /// One says that it may have left.
    pub(super) unknown: bool,
    /// One says that it met a fault of its queue.
    pub(super) faulted: bool,
    /// The last one that says that there was no room or no buffer for it.
    pub(super) waits: Option<PendingCause>,
}

impl From<Fate> for Said {
    fn from(fate: Fate) -> Self {
        let waits = match fate {
            Fate::Pending(cause @ (PendingCause::WouldBlock | PendingCause::NoBuffers)) => {
                Some(cause)
            }
            _ => None,
        };
        Self {
            last: fate,
            submitted: fate == Fate::Submitted,
            unknown: matches!(fate, Fate::Uncertain { .. }),
            faulted: matches!(fate, Fate::Pending(PendingCause::Faulted(_))),
            waits,
        }
    }
}

/// Reads all of `report` after the flush of a datagram without a guard alone.
pub(super) fn said(report: &mut TxReport) -> Said {
    let mut all = Said::from(Fate::Unreported);
    while let Some(entry) = report.pop_front() {
        let one = Said::from(Fate::of(Some(entry.outcome)));
        all = Said {
            last: one.last,
            submitted: all.submitted || one.submitted,
            unknown: all.unknown || one.unknown,
            faulted: all.faulted || one.faulted,
            waits: one.waits.or(all.waits),
        };
    }
    all
}
