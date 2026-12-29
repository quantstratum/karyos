// SPDX-License-Identifier: Apache-2.0

//! The gate of a publication over several destinations (ADR-0151).
//!
//! Each destination has a **seat**, which it keeps from its addition to its
//! removal: a ring of heads for each lane, and what left it without a proof.
//! The sender names the seat it serves ([`GuardGate::serve_seat`],
//! [`GuardGate::repair_seat`]) and then uses the gate as on one path.
//!
//! - **One charge for a datagram.** It is made when the datagram is read
//!   ([`GuardGate::read`]), which holds it as a copy does until every
//!   destination has its copy ([`GuardGate::read_done`]), so one that takes its
//!   copy later takes no tokens. They come back only when nothing holds the
//!   datagram and no copy may have been sent.
//! - **The turn at the rate.** A head that waits for tokens keeps its turn over
//!   the destinations, as over the lanes of one sender (karyos#1644): until its
//!   destination is served again, nobody else pays for another datagram. The
//!   same holds between the repairs of two destinations.
//! - **Every repair is checked** as a first exposure: what left to another
//!   destination proves nothing for this one. It takes tokens only for what was
//!   never paid for.
//! - **Work in flight outlives the seat.** A removal gives the seat back at
//!   once. What the destination had exposed without a conclusive report stays in
//!   flight, under its route, until the queues of that route are closed
//!   ([`GuardGate::route_closed`]) or the endpoint was reset
//!   ([`GuardGate::seats_reset`]).
//! - **The membership.** A seat is of a destination, and a membership is of one
//!   receiver there, from its join to its end ([`GuardGate::join_seat`],
//!   [`GuardGate::end_seat`]). Proofs are the membership's ([`LaneProof`]): what was
//!   staged before a join proves nothing for the one that joined. Its row in the
//!   acknowledgement has its last run of each lane, also after its end.
//! - **One receiver at two destinations** is one membership with two addresses. It
//!   counts as two here: each seat has its own proof and its own row, and what the
//!   two addresses got is never put together. A message that only both of them
//!   together have whole is `Unknown`, as ADR-0151, 3.8 allows.

use std::net::SocketAddr;

use karyos_io::backend::RouteId;
use karyos_io::lanes::SenderFailure;
use karyos_sys::applied_epoch::{MembershipId, Memberships, ProvenRun};

use super::*;

/// A head that waits for the rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Turn {
    seat: usize,
    lane: usize,
    end: u64,
}

/// A membership that ended, with the last run that was proven for it in each lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ended {
    pub(crate) membership: MembershipId,
    pub(crate) runs: [Option<ProvenRun>; Lane::COUNT as usize],
}

/// The seats of a gate, and what is common to them.
#[derive(Debug)]
pub(super) struct Seats {
    /// Whether each seat has a destination.
    taken: Vec<bool>,
    /// The membership at each seat, and the address where it is.
    members: Vec<Option<(SocketAddr, MembershipId)>>,
    /// The rows of the acknowledgement, whose cell the gate writes.
    rows: Memberships,
    /// A row changed since the last publication.
    rows_changed: bool,
    /// The seat whose destination is served.
    at: usize,
    /// The gate let the first send through that is flushed or was last.
    permitted: bool,
    /// One that it had not let through may have left: its endpoint needs a
    /// reset.
    defied: bool,
    /// The first send that waits for the rate.
    turn: Option<Turn>,
    /// The seat whose repair waits for the rate.
    repair_turn: Option<usize>,
    /// Removed destinations' work in flight, by the route that ends it.
    departed: Vec<(RouteId, u64)>,
    /// The same, of those that found no room above or had no route: only a
    /// reset ends it.
    departed_more: u64,
}

impl Seats {
    fn new(seats: usize, rows: Memberships) -> Self {
        Self {
            taken: vec![false; seats],
            members: vec![None; seats],
            rows,
            rows_changed: false,
            at: 0,
            permitted: false,
            defied: false,
            turn: None,
            repair_turn: None,
            // Removals can be faster than the closes: twice the seats.
            departed: Vec::with_capacity(seats.saturating_mul(2)),
            departed_more: 0,
        }
    }

    /// The seat whose destination is served.
    pub(super) const fn at(&self) -> usize {
        self.at
    }

    pub(super) const fn permit(&mut self, permitted: bool) {
        self.permitted = permitted;
    }

    /// The first send flushed last may have left: whether the gate had denied it,
    /// which is noted.
    pub(super) const fn defied(&mut self) -> bool {
        self.defied |= !self.permitted;
        !self.permitted
    }

    /// Whether a row changed since the last publication.
    pub(super) const fn rows_changed(&self) -> bool {
        self.rows_changed
    }

    /// Something was proven for the membership served.
    pub(super) const fn note_run(&mut self) {
        self.rows_changed = true;
    }

    /// Publishes `applied` with the rows as the `lanes` have them.
    pub(super) fn publish(&mut self, applied: Applied, lanes: &[State]) {
        for seat in 0..self.members.len() {
            self.write_row(seat, lanes);
        }
        self.rows.publish(applied);
        self.rows_changed = false;
    }

    /// Writes the last runs of the membership at `seat` in its row.
    fn write_row(&mut self, seat: usize, lanes: &[State]) -> Option<Ended> {
        let (address, membership) = self.members.get(seat).copied().flatten()?;
        let mut runs = [None; Lane::COUNT as usize];
        for state in lanes {
            let last = state.frontier.proof.as_ref();
            let run = last
                .and_then(|proof| proof.last_run(seat))
                .and_then(|(from, to)| ProvenRun::new(from, to));
            // Refused only for a membership without a row, and each has one.
            let _ = self.rows.prove(address, membership, state.lane, run);
            if let Some(slot) = runs.get_mut(usize::from(state.lane.get())) {
                *slot = run;
            }
        }
        Some(Ended { membership, runs })
    }

    /// Whether `lane`'s datagram ending at `end` waits behind another one that
    /// waits at another seat. A copy of that same one does not.
    pub(super) fn behind(&self, lane: usize, end: u64) -> bool {
        self.turn
            .is_some_and(|turn| turn.seat != self.at && (turn.lane, turn.end) != (lane, end))
    }

    /// `lane`'s datagram ending at `end` waits for the rate.
    pub(super) fn wait(&mut self, lane: usize, end: u64) {
        let seat = self.at;
        self.turn.get_or_insert(Turn { seat, lane, end });
    }

    /// `lane`'s datagram ending at `end` was paid for.
    pub(super) fn paid(&mut self, lane: usize, end: u64) {
        self.turn = self
            .turn
            .filter(|turn| (turn.lane, turn.end) != (lane, end));
    }

    /// Whether a repair of another destination waits for the rate.
    pub(super) fn behind_repair(&self) -> bool {
        self.repair_turn.is_some_and(|seat| seat != self.at)
    }

    /// A repair of the destination served waits for the rate.
    pub(super) fn wait_to_repair(&mut self) {
        self.repair_turn.get_or_insert(self.at);
    }

    /// Removed destinations' work in flight; `None` past `u64`.
    pub(super) fn departed(&self) -> Option<u64> {
        self.departed
            .iter()
            .try_fold(self.departed_more, |sum, (_, count)| {
                sum.checked_add(*count)
            })
    }

    /// `count` exposures of a removed destination are in flight on `route`.
    fn depart(&mut self, route: Option<RouteId>, count: u64) {
        if count == 0 {
            return;
        }
        match route {
            Some(route) if self.departed.len() < self.departed.capacity() => {
                self.departed.push((route, count));
            }
            _ => self.departed_more = self.departed_more.saturating_add(count),
        }
    }
}

impl GuardGate {
    /// [`GuardGate::new`] for a publication over at most `seats` destinations
    /// at once. Each one's sender has the lanes of `lanes`, in their order. The
    /// gate writes the cell of `rows`, which have room for as many.
    ///
    /// # Errors
    ///
    /// [`GateError::InvalidRatePolicy`] and [`GateError::LaneCount`].
    pub(crate) fn new_seated(
        word: Arc<dyn SharedWords>,
        rows: Memberships,
        lanes: &[GateLane],
        seats: usize,
        rate: Option<RatePolicy>,
        max_datagram: u64,
        now: u64,
    ) -> Result<Self, GateError> {
        let cell = Arc::clone(rows.cell());
        let mut gate = Self::build(word, cell, lanes, seats, rate, max_datagram, now)?;
        for state in &mut gate.lanes {
            // The datagram read, which no copy holds yet.
            let held = state.bound.saturating_mul(seats);
            state.charges.reserve_exact(held.saturating_add(1));
            state.frontier.proof = Some(Box::new(LaneProof::new(seats)));
        }
        gate.seats = Some(Seats::new(seats, rows));
        Ok(gate)
    }

    /// A seat for a new destination; `None` when all are taken, and for a gate
    /// without seats.
    pub(crate) fn take_seat(&mut self) -> Option<usize> {
        let seats = self.seats.as_mut()?;
        let seat = seats.taken.iter().position(|taken| !taken)?;
        if let Some(taken) = seats.taken.get_mut(seat) {
            *taken = true;
        }
        Some(seat)
    }

    /// The receiver at `address`, whose destination has `seat`, joined as
    /// `membership`. One that was there before ended.
    pub(crate) fn join_seat(&mut self, seat: usize, address: SocketAddr, membership: MembershipId) {
        let _ = self.end_seat(seat);
        let Some(seats) = &mut self.seats else {
            return;
        };
        let Some(member) = seats.members.get_mut(seat) else {
            return;
        };
        // The rows have a place for each seat, and no two seats have one address.
        // Without a row nothing is proven for it, which errs to `Unknown`.
        if seats.rows.join(address, membership).is_err() {
            bump(&mut self.counts.faults, &mut self.counts.overflows);
            return;
        }
        *member = Some((address, membership));
        seats.rows_changed = true;
        for state in &mut self.lanes {
            if let Some(proof) = &mut state.frontier.proof {
                proof.member(seat, true);
            }
        }
    }

    /// The membership at `seat` ended: what it had not whole nobody completes for
    /// it, and what is still staged there proves nothing any more. `None` without
    /// one.
    pub(crate) fn end_seat(&mut self, seat: usize) -> Option<Ended> {
        let seats = self.seats.as_mut()?;
        let ended = seats.write_row(seat, &self.lanes)?;
        let member = seats.members.get_mut(seat).and_then(Option::take);
        if let Some((address, membership)) = member {
            let _ = seats.rows.end(address, membership);
        }
        seats.rows_changed = true;
        for state in &mut self.lanes {
            if let Some(proof) = &mut state.frontier.proof {
                proof.member(seat, false);
            }
            for head in state.heads.get_mut(seat).into_iter().flatten() {
                head.own = false;
            }
        }
        Some(ended)
    }

    /// What a catch-up of `lane` has still to send to the destination at `seat`:
    /// a message in it can still be proven whole.
    pub(crate) fn catching_up(&mut self, lane: usize, seat: usize, range: Option<(u64, u64)>) {
        if let Some(proof) = self.proof(lane) {
            proof.catching_up(seat, range);
        }
    }

    fn proof(&mut self, lane: usize) -> Option<&mut LaneProof> {
        self.lanes.get_mut(lane)?.frontier.proof.as_deref_mut()
    }

    /// The destination at `seat` is served now: until the next one is named,
    /// what the gate is asked and told is of it. Its turn at the rate begins
    /// anew.
    pub(crate) fn serve_seat(&mut self, seat: usize) {
        if let Some(seats) = &mut self.seats {
            seats.at = seat;
            seats.turn = seats.turn.filter(|turn| turn.seat != seat);
        }
    }

    /// [`GuardGate::serve_seat`] for its repairs.
    pub(crate) fn repair_seat(&mut self, seat: usize) {
        if let Some(seats) = &mut self.seats {
            seats.at = seat;
            seats.repair_turn = seats.repair_turn.filter(|held| *held != seat);
        }
    }

    /// The repairs of every destination were served, or cancelled: whether one
    /// still waits for the rate. First sends that take tokens wait then.
    pub(crate) fn end_repair_round(&mut self, waits: bool) {
        self.repair_waits = waits;
        if !waits && let Some(seats) = &mut self.seats {
            seats.repair_turn = None;
        }
    }

    /// The destination at `seat` is removed, its queues opened on `route`. The
    /// seat is free at once; what it had in flight stays so until
    /// [`GuardGate::route_closed`] or a reset. Returns its membership.
    pub(crate) fn leave_seat(&mut self, seat: usize, route: Option<RouteId>) -> Option<Ended> {
        let ended = self.end_seat(seat);
        let mut count = 0u64;
        for lane in 0..self.lanes.len() {
            if let Some(state) = self.lanes.get(lane) {
                let exposed = state
                    .heads
                    .get(seat)
                    .map_or(0, |ring| ring.iter().filter(|entry| entry.exposed).count());
                count = count
                    .saturating_add(u64::try_from(exposed).unwrap_or(u64::MAX))
                    .saturating_add(state.unknown.get(seat).copied().unwrap_or(0));
            }
            self.drop_route(lane, seat, false);
            if let Some(proof) = self.proof(lane) {
                proof.leave(seat);
            }
        }
        if let Some(seats) = &mut self.seats {
            seats.depart(route, count);
            if let Some(taken) = seats.taken.get_mut(seat) {
                *taken = false;
            }
            seats.turn = seats.turn.filter(|turn| turn.seat != seat);
            seats.repair_turn = seats.repair_turn.filter(|held| *held != seat);
        }
        ended
    }

    /// Every queue on `route` was closed, so nothing of a removed destination
    /// is left there to be exposed or reported.
    pub(crate) fn route_closed(&mut self, route: RouteId) {
        if let Some(seats) = &mut self.seats {
            seats.departed.retain(|(held, _)| *held != route);
        }
    }

    /// The endpoint was reset: nothing of any destination is in flight, those
    /// removed included, and every record goes. `rewound` as for
    /// [`GuardGate::reopen`].
    pub(crate) fn seats_reset(&mut self, rewound: bool) {
        for lane in 0..self.lanes.len() {
            let rings = self.lanes.get(lane).map_or(0, |state| state.heads.len());
            for seat in 0..rings {
                self.drop_route(lane, seat, rewound);
            }
            self.end_read(lane, rewound);
            if rewound && let Some(proof) = self.proof(lane) {
                proof.reads_again();
            }
        }
        if let Some(seats) = &mut self.seats {
            seats.turn = None;
            seats.repair_turn = None;
            seats.departed.clear();
            seats.departed_more = 0;
        }
    }

    /// `lane`'s next datagram was read, as `head` (its token is not used): its
    /// charge is made, and held until [`GuardGate::read_done`]. `bounds` are its
    /// message boundaries.
    pub(crate) fn read(&mut self, lane: usize, head: GateHead, bounds: Option<Bounds>) {
        if let Some(state) = self.lanes.get_mut(lane) {
            let paid = state.frontier.unpaid.taken(head.start, head.end);
            state.charges.push_back(Charge::new(head, paid));
            state.reading = true;
            state.frontier.staged(&head);
            if let Some(proof) = &mut state.frontier.proof {
                proof.read(Run {
                    from: head.start,
                    to: head.end,
                    bounds,
                });
            }
        }
    }

    /// Nobody else gets a copy of the datagram that `lane` read last: each
    /// destination has one, or the lane is given up.
    pub(crate) fn read_done(&mut self, lane: usize) {
        self.end_read(lane, false);
    }

    fn end_read(&mut self, lane: usize, rewound: bool) {
        let Some(state) = self.lanes.get_mut(lane) else {
            return;
        };
        if !std::mem::take(&mut state.reading) {
            return;
        }
        if let Some(proof) = &mut state.frontier.proof {
            proof.read_done();
        }
        let Some(end) = state.charges.back().map(|charge| charge.head.end) else {
            return;
        };
        let charge = settle(
            &mut self.limiter,
            &mut state.charges,
            end,
            false,
            Fate::Unsent,
        );
        if let Some(charge) = charge {
            state
                .frontier
                .decided(&charge, state.aborting.is_some(), rewound);
        }
    }

    /// Records a copy of the datagram that `lane` read last, committed with
    /// `token` to that lane's queue of the destination at `seat`, at its tail, in
    /// both `sender` ([`LaneSender::staged`]) and the gate.
    ///
    /// # Errors
    ///
    /// See [`GateStageError`]; nothing is recorded on error.
    pub(crate) fn stage_seat(
        &mut self,
        sender: &mut LaneSender,
        (seat, lane): (usize, usize),
        staged: Staged,
        token: SenderToken,
    ) -> Result<(), GateStageError> {
        let unknown = GateStageError::UnknownLane { lane };
        let state = self.lanes.get_mut(lane).ok_or(unknown)?;
        let ring = state.heads.get_mut(seat).ok_or(unknown)?;
        if ring.len() >= state.bound {
            return Err(GateStageError::Full { lane });
        }
        let charge = state.charges.back_mut().filter(|_| state.reading);
        let (Some(charge), true) = (charge, sender.pending(lane) == Some(ring.len())) else {
            return Err(GateStageError::OutOfStep { lane });
        };
        let holders = charge
            .holders
            .checked_add(1)
            .ok_or(GateStageError::OutOfStep { lane })?;
        sender
            .staged(lane, staged)
            .map_err(GateStageError::Sender)?;
        charge.holders = holders;
        let proof = state.frontier.proof.as_deref_mut();
        let (own, bounds) = proof.map_or((false, None), |proof| {
            (proof.has_member(seat), proof.staged(seat))
        });
        ring.push_back(Head {
            head: GateHead {
                token,
                ..charge.head
            },
            ticket: staged.ticket,
            exposed: false,
            bounds,
            own,
        });
        Ok(())
    }

    /// A repair up to `to` left to the destination served, or may have. One
    /// without a proof is in flight as a first send of unknown exposure is. Nothing
    /// without seats.
    pub(super) fn repaired_at_seat(&mut self, lane: usize, to: u64, left: bool) {
        let (Some(seats), Some(state)) = (self.seats.as_ref(), self.lanes.get_mut(lane)) else {
            return;
        };
        state.frontier.may_have_left(to);
        if !left && let Some(count) = state.unknown.get_mut(seats.at()) {
            bump(count, &mut self.counts.overflows);
        }
    }

    /// A repair of `from` to `to`, with the message boundaries `bounds`, was
    /// provably handed over to the destination served.
    pub(crate) fn repair_proven(
        &mut self,
        lane: usize,
        (from, to): (u64, u64),
        bounds: Option<Bounds>,
    ) {
        let Some(seats) = &mut self.seats else {
            return;
        };
        seats.note_run();
        let seat = seats.at();
        if let Some(proof) = self.proof(lane) {
            proof.prove(seat, Run { from, to, bounds });
        }
    }

    /// Whether a frame that goes past the lanes may leave now for `lane`: a
    /// heartbeat or an EOS. The check of a first send, on a fresh reading of
    /// the word and of the lease, without the rate.
    pub(crate) fn permits_header(&mut self, lane: usize) -> bool {
        let open = self.open_now(lane);
        // No handoff of this frame is judged.
        self.handoff.checked = None;
        open
    }

    /// Whether the gate holds back what goes past the lanes, a SETUP or an ERR,
    /// by the word and the lease as they are now. It applies nothing: the close
    /// is applied at the next check.
    pub(crate) fn withholds(&self) -> bool {
        let now = (self.handoff.clock)();
        self.guard_closed
            || self.handoff.breached
            || self.lanes.iter().any(|state| {
                let open = GuardState {
                    epoch: state.epoch,
                    open: true,
                };
                guard::load_in(&*self.word, 0) != Ok(open)
                    || self.lease.as_ref().is_some_and(|lease| {
                        lease
                            .read_with(|| self.word.load_acquire(0))
                            .is_none_or(|read| !read.admits(state.epoch, now))
                    })
            })
    }

    /// A repair in `lane` that the gate had not let through was reported as one that
    /// left, or its reports contradict each other: a fault, which ends the lane.
    pub(crate) fn repair_defied(&mut self, lane: usize) {
        let _ = self.fault(Some(lane));
    }

    /// The destination served was served its first sends, which ended with `failure`.
    /// Whether one that the gate had not let through may have left: it was reported
    /// so, or its reports contradict each other, which is a fault too. Only a reset
    /// proves what became of it.
    pub(crate) fn first_send_defied(&mut self, failure: Option<SenderFailure>) -> bool {
        let Some(seats) = &mut self.seats else {
            return false;
        };
        let seat = seats.at();
        if let Some(SenderFailure::Invariant { lane, .. }) = failure
            && seats.defied()
            && let Some(state) = self.lanes.get_mut(lane)
        {
            state.frontier.may_have_left(state.frontier.staged_hi);
            if let Some(count) = state.unknown.get_mut(seat) {
                bump(count, &mut self.counts.overflows);
            }
            self.fault(Some(lane));
        }
        self.seats
            .as_mut()
            .is_some_and(|seats| std::mem::take(&mut seats.defied))
    }

    /// The membership at `seat`.
    #[cfg(test)]
    pub(crate) fn member_at(&self, seat: usize) -> Option<MembershipId> {
        let member = self.seats.as_ref()?.members.get(seat)?;
        member.map(|(_, membership)| membership)
    }

    /// Whether the gate is one over several destinations.
    pub(crate) const fn seated(&self) -> bool {
        self.seats.is_some()
    }
}
