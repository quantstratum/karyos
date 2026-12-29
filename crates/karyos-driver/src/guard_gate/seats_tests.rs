// SPDX-License-Identifier: Apache-2.0

//! The gate of a publication over several destinations (ADR-0151, karyos#1702):
//! its seats over one scripted sockets endpoint, one lane sender for each.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{Ipv4Addr, SocketAddr};

use karyos_client::HeapWords;
use karyos_io::backend::{
    Authority, BackendEpoch, Budget as CompletionBudget, CancelOutcome, ClaimError, Commit,
    CompletionHandler, CompletionOutcome, FlushOutcome, FlushRequest, InstanceId, QueueError,
    ReturnReason, RouteId, TxBackend, TxEntry, TxFrame, TxItemOutcome, TxOptions, TxQueueConfig,
    TxReport, TxTicket,
};
use karyos_io::lanes::SenderFailure;
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsTx};
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::lanes::drr::{Budget, DrrConfig};
use karyos_sys::applied_epoch::{CopiedRows, MembershipId, MembershipRow, Memberships};
use karyos_sys::rate_limit::Rate;
use karyos_sys::submission_frontier::Final;
use karyos_sys::sync::Ordering;

use super::*;

const SECOND: u64 = 1_000_000_000;
const SEATS: usize = 3;
const LANES: usize = 2;
const BOUND: u16 = 4;
/// A datagram here: 64 bytes, charged 64.
const FRAME: u16 = 64;
const MAX_FRAME: u16 = 256;

/// Two lanes toward three destinations, of which the first two have a seat,
/// guarded by an open epoch 2.
struct Fixture {
    tx: SocketsTx<ScriptedSocket>,
    socket: ScriptedSocket,
    routes: Vec<RouteId>,
    queues: Vec<Vec<TxQueueId>>,
    senders: Vec<LaneSender>,
    gate: GuardGate,
    word: Arc<HeapWords>,
    cell: Arc<AppliedEpoch>,
    frontier: Arc<SubmissionFrontier>,
    next_token: u64,
    next_position: [u64; LANES],
}

fn address(seat: usize) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 7_701 + u16::try_from(seat).unwrap()))
}

/// The membership of `generation` in the slot that `seat` has here.
fn member(seat: usize, generation: u32) -> MembershipId {
    MembershipId {
        slot: u32::try_from(seat).unwrap(),
        generation,
    }
}

fn rate(burst: u64) -> RatePolicy {
    RatePolicy {
        messages: Rate {
            per_second: 1,
            burst,
        },
        bytes: None,
    }
}

impl Fixture {
    fn new(rate: Option<RatePolicy>) -> Self {
        let mut config = SocketsConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 7_700)));
        config.max_datagram = NonZeroU16::new(MAX_FRAME).unwrap();
        config.tx_slots = NonZeroU16::new(32).unwrap();
        config.max_queues = NonZeroU16::new(8).unwrap();
        config.max_routes = NonZeroU16::new(4).unwrap();
        config.max_batch = NonZeroU16::new(8).unwrap();
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, socket).unwrap();
        let (mut tx, _rx) = endpoint.split().unwrap();
        let mut routes = Vec::new();
        let mut queues = Vec::new();
        let mut senders = Vec::new();
        for port in 7_701..=7_703 {
            let route = tx
                .add_route(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
                .unwrap();
            let bound = NonZeroU16::new(BOUND).unwrap();
            let own: Vec<TxQueueId> = (0..LANES)
                .map(|_| {
                    tx.open_queue(TxQueueConfig::new(Authority::FIRST, route, bound))
                        .unwrap()
                })
                .collect();
            let quanta = [u64::from(MAX_FRAME); LANES];
            let drr = DrrConfig::new(&quanta, u64::from(MAX_FRAME)).unwrap();
            senders.push(LaneSender::new(drr, &own, usize::from(BOUND)).unwrap());
            routes.push(route);
            queues.push(own);
        }
        let word = Arc::new(HeapWords::zeroed(1));
        word.words()[0].store(guard::created(), Ordering::Release);
        assert_eq!(guard::reopen(&word.words()[0], 1), Ok(2));
        let rows = Memberships::new(u8::try_from(SEATS).unwrap());
        let cell = Arc::clone(rows.cell());
        let lanes = [0, 1].map(|lane| GateLane {
            lane: Lane::try_new(lane).unwrap(),
            epoch: 2,
            bound: usize::from(BOUND),
        });
        let mut gate = GuardGate::new_seated(
            Arc::clone(&word) as Arc<dyn SharedWords>,
            rows,
            &lanes,
            SEATS,
            rate,
            u64::from(MAX_FRAME),
            0,
        )
        .unwrap();
        let frontier = Arc::new(SubmissionFrontier::new());
        gate.set_frontier(Arc::clone(&frontier));
        assert_eq!(gate.take_seat(), Some(0));
        assert_eq!(gate.take_seat(), Some(1));
        for seat in 0..2 {
            gate.join_seat(seat, address(seat), member(seat, 1));
        }
        Self {
            tx,
            socket: observer,
            routes,
            queues,
            senders,
            gate,
            word,
            cell,
            frontier,
            next_token: 1,
            next_position: [0; LANES],
        }
    }

    /// Commits a datagram to the queue of `lane` at `seat`.
    fn commit(&mut self, seat: usize, lane: usize) -> (Staged, SenderToken) {
        let token = SenderToken::new(self.next_token);
        self.next_token += 1;
        let queue = self.queues[seat][lane];
        let mut frame = self.tx.claim_tx(queue, usize::from(FRAME)).unwrap();
        frame.bytes_mut().fill(7);
        let ticket = frame
            .commit(Commit {
                len: usize::from(FRAME),
                token,
                options: TxOptions::none(),
            })
            .unwrap();
        let staged = Staged {
            ticket,
            charge: u64::from(FRAME),
            len: FRAME,
        };
        (staged, token)
    }

    /// Reads the next datagram of `lane`, one message, for the seats in `on`.
    fn read(&mut self, lane: usize, on: &[usize]) {
        let start = self.next_position[lane];
        let end = start + u64::from(FRAME);
        self.next_position[lane] = end;
        self.gate.read(
            lane,
            GateHead {
                token: SenderToken::new(0),
                length: u64::from(FRAME),
                messages: 1,
                start,
                end,
            },
            Some(Bounds {
                first: start,
                last: end,
            }),
        );
        for &seat in on {
            let (staged, token) = self.commit(seat, lane);
            self.gate
                .stage_seat(&mut self.senders[seat], (seat, lane), staged, token)
                .unwrap();
        }
        self.gate.read_done(lane);
    }

    /// Serves `seat`; returns how many datagrams the socket got.
    fn serve(&mut self, seat: usize) -> usize {
        let before = self.socket.send_calls();
        self.gate.serve_seat(seat);
        let budget = Budget {
            work: 64,
            bytes: 10_000,
        };
        let _ = self.senders[seat].serve(&mut self.tx, &mut self.gate, budget);
        usize::try_from(self.socket.send_calls() - before).unwrap()
    }

    fn accept(&self, count: usize) {
        for _ in 0..count {
            self.socket.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
    }

    fn close(&self) {
        let _ = guard::close(&self.word.words()[0]).unwrap();
    }

    /// Takes back what `seat` still has staged on `lane`.
    fn cancel(&mut self, seat: usize, lane: usize) {
        self.gate.serve_seat(seat);
        self.senders[seat]
            .cancel(&mut self.tx, lane, &mut self.gate)
            .unwrap();
    }
}

impl Drop for Fixture {
    /// Returns every pending item: a TX half refuses to drop with some.
    fn drop(&mut self) {
        let mut report = TxReport::new();
        for queue in self.queues.concat() {
            while let Ok(outcome) = self.tx.cancel_pending(queue, &mut report) {
                while report.pop_front().is_some() {}
                if !outcome.more {
                    break;
                }
            }
        }
    }
}

/// How the report of an exposed copy fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Report {
    /// It says that the exposure is unknown.
    Unknown,
    /// There is none.
    Missing,
    /// It is of another datagram, as returned.
    Foreign,
    /// It comes twice, last as returned.
    Twice,
    /// The lane sender and the gate disagree on the datagram. No backend does
    /// that: the lane sender refuses a report that is not of its head, so this
    /// one is given to the gate itself.
    Mismatch,
}

/// The endpoint, whose next report is `report`.
struct Faulty<'a> {
    tx: &'a mut SocketsTx<ScriptedSocket>,
    report: Report,
    /// Of another datagram.
    other: TxTicket,
}

impl TxBackend for Faulty<'_> {
    type Frame<'a>
        = <SocketsTx<ScriptedSocket> as TxBackend>::Frame<'a>
    where
        Self: 'a;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Self::Frame<'_>, ClaimError> {
        self.tx.claim_tx(queue, len)
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        let outcome = self.tx.flush(request, gate, report);
        let sent = report.pop_front().unwrap();
        assert!(matches!(sent.outcome, TxItemOutcome::Submitted { .. }));
        let returned = TxItemOutcome::Returned {
            reason: ReturnReason::Cancelled,
        };
        let entries: &[(TxTicket, TxItemOutcome)] = match self.report {
            Report::Unknown => &[(sent.ticket, TxItemOutcome::Unknown)],
            Report::Foreign => &[(self.other, returned)],
            Report::Twice => &[(sent.ticket, sent.outcome), (sent.ticket, returned)],
            Report::Missing | Report::Mismatch => &[],
        };
        let mut writer = report.writer().unwrap();
        for &(ticket, outcome) in entries {
            let entry = TxEntry {
                ticket,
                outcome,
                ..sent
            };
            writer.push(entry).unwrap();
        }
        outcome
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        budget: CompletionBudget,
        handler: &mut H,
    ) -> CompletionOutcome {
        self.tx.poll_completions(budget, handler)
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.tx.cancel_pending(queue, report)
    }
}

/// A copy to the second seat was exposed and its report is `report`.
fn exposed(report: Report) -> Fixture {
    exposed_with(report, None)
}

fn exposed_with(report: Report, rate: Option<RatePolicy>) -> Fixture {
    let mut f = Fixture::new(rate);
    f.read(0, &[0, 1]);
    let (other, _) = f.commit(2, 0);
    f.gate.serve_seat(1);
    if report == Report::Mismatch {
        let token = f.gate.lanes[0].heads[1].front().unwrap().head.token;
        f.gate.flushing(0);
        let decision = f.gate.check(&Exposure {
            authority: Authority::FIRST,
            route: f.routes[1],
            epoch: BackendEpoch::FIRST,
            tokens: &[token],
            lengths: &[FRAME],
        });
        let count = NonZeroU16::MIN;
        assert_eq!(decision, GateDecision::Permit { count });
        f.gate.left(0, other, Left::Submitted);
        assert_eq!(f.gate.abort_cause(0), Some(AbortCause::Fault));
    } else {
        f.accept(1);
        let budget = Budget {
            work: 64,
            bytes: 10_000,
        };
        let mut tx = Faulty {
            tx: &mut f.tx,
            report,
            other: other.ticket,
        };
        let served = f.senders[1].serve(&mut tx, &mut f.gate, budget);
        // The lane sender refuses what is not one report of its head.
        let refused = matches!(
            served.failure,
            Some(SenderFailure::Invariant { lane: 0, .. })
        );
        assert_eq!(refused, report != Report::Unknown, "{report:?}");
        assert_eq!(f.socket.send_calls(), 1, "{report:?}: it left");
    }
    assert_eq!(f.gate.in_flight(), Some(1), "{report:?}");
    f
}

const REPORTS: [Report; 5] = [
    Report::Unknown,
    Report::Missing,
    Report::Foreign,
    Report::Twice,
    Report::Mismatch,
];

/// ADR-0151, 4.6: a removal ends no exposure without a conclusive report, also
/// when the next destination has the seat, until the queues of its route are
/// closed. The close is applied and its work in flight says so.
#[test]
fn a_removed_destinations_exposure_stays_in_flight_until_its_route_closes() {
    for report in REPORTS {
        let mut f = exposed(report);
        let route = f.routes[1];
        f.gate.leave_seat(1, Some(route));
        assert_eq!(f.gate.in_flight(), Some(1), "{report:?}: removed");
        assert_eq!(f.gate.take_seat(), Some(1), "free at once");
        assert_eq!(f.gate.in_flight(), Some(1), "{report:?}: used again");
        f.close();
        f.gate.between_gates();
        let applied = f.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, 1), "{report:?}");
        let other = f.routes[0];
        f.gate.route_closed(other);
        f.gate.between_gates();
        assert_eq!(f.cell.try_read().unwrap().in_flight, 1, "another route");
        f.gate.route_closed(route);
        f.gate.between_gates();
        assert_eq!(f.cell.try_read().unwrap().in_flight, 0, "{report:?}");
    }
}

/// A reset ends it too, and one without a route waits for that.
#[test]
fn a_reset_ends_what_removed_destinations_left() {
    for report in REPORTS {
        let mut f = exposed(report);
        f.gate.leave_seat(1, None);
        for route in f.routes.clone() {
            f.gate.route_closed(route);
        }
        assert_eq!(f.gate.in_flight(), Some(1), "{report:?}");
        f.gate.seats_reset(false);
        assert_eq!(f.gate.in_flight(), Some(0), "{report:?}");
    }
}

/// An abort finishes the lane while a copy that never left is still staged: the
/// record says at once that the other one may have.
#[test]
fn a_copy_that_may_have_left_is_unknown_before_the_others_come_back() {
    let mut f = exposed(Report::Unknown);
    f.close();
    f.gate.between_gates();
    let (state, at) = f.frontier.read(Lane::ZERO);
    assert!(matches!(state, Final::Finished { .. }), "{state:?}");
    assert!(at.sent_hi >= u64::from(FRAME), "{at:?}");
    f.cancel(0, 0);
}

/// The turn at the rate goes over the destinations: a datagram that waits for a
/// token at one is not overtaken by another one at the next. A copy of the same
/// datagram is not another one.
#[test]
fn a_datagram_that_waits_for_the_rate_keeps_its_turn_over_the_destinations() {
    let mut f = Fixture::new(Some(rate(1)));
    f.read(0, &[0]);
    f.accept(1);
    assert_eq!(f.serve(0), 1);
    assert_eq!(f.gate.message_tokens(), Some(0));
    f.read(0, &[0]);
    f.read(1, &[1]);
    f.accept(8);
    assert_eq!(f.serve(0), 0);
    f.gate.set_now(SECOND);
    assert_eq!(f.serve(1), 0, "behind the one that waits");
    assert_eq!(f.serve(0), 1);
    f.gate.set_now(2 * SECOND);
    assert_eq!(f.serve(1), 1);
    // A copy of the one that waits pays for both.
    f.read(0, &[0, 1]);
    assert_eq!(f.serve(0), 0);
    f.gate.set_now(3 * SECOND);
    assert_eq!(f.serve(1), 1);
    assert_eq!(f.serve(0), 1);
    assert_eq!(f.gate.message_tokens(), Some(0));
    // The turn of a removed destination is nobody's.
    f.read(0, &[0]);
    f.read(1, &[1]);
    assert_eq!(f.serve(0), 0);
    let route = f.routes[0];
    f.gate.leave_seat(0, Some(route));
    f.gate.set_now(4 * SECOND);
    assert_eq!(f.serve(1), 1);
}

/// The same between the repairs of two destinations.
#[test]
fn a_repair_that_waits_for_the_rate_keeps_its_turn_over_the_destinations() {
    let mut f = Fixture::new(Some(rate(1)));
    f.read(0, &[0]);
    f.accept(1);
    assert_eq!(f.serve(0), 1);
    f.gate.repair_seat(0);
    assert!(!f.gate.affords_repair(u64::from(FRAME), 1));
    f.gate.set_now(SECOND);
    f.gate.repair_seat(1);
    assert!(!f.gate.affords_repair(u64::from(FRAME), 1), "behind it");
    f.gate.repair_seat(0);
    assert!(f.gate.affords_repair(u64::from(FRAME), 1));
}

/// ADR-0151, section 6: what one copy paid for takes no tokens in a repair to
/// anybody. One that packs it with what nobody paid for does.
#[test]
fn a_repair_pays_when_a_part_of_it_was_not_paid_for() {
    let frame = u64::from(FRAME);
    let mut f = Fixture::new(Some(rate(1)));
    f.read(0, &[0, 1]);
    f.read(0, &[0, 1]);
    f.accept(1);
    assert_eq!(f.serve(0), 1, "the burst");
    assert_eq!(f.gate.unpaid(0, 0, frame), None);
    assert_eq!(f.gate.unpaid(0, 0, 2 * frame), Some((frame, 2 * frame)));
    // Each one is checked, also of what the other destination has.
    assert_eq!(f.gate.unsent(0, 0, frame), Some((0, frame)));
}

/// The copies come back unsent: the tokens do too, once, with the last one.
#[test]
fn the_tokens_come_back_with_the_last_copy_that_never_left() {
    let mut f = Fixture::new(Some(rate(1)));
    f.read(0, &[0, 1]);
    // The socket would block: paid, and not sent.
    let _ = f.serve(0);
    assert_eq!(f.gate.message_tokens(), Some(0));
    f.cancel(0, 0);
    assert_eq!(f.gate.message_tokens(), Some(0), "the other one holds it");
    f.cancel(1, 0);
    assert_eq!(f.gate.message_tokens(), Some(1));
    // One copy may have left: nothing comes back.
    f.read(0, &[0, 1]);
    f.accept(1);
    assert_eq!(f.serve(0), 1);
    f.cancel(1, 0);
    assert_eq!(f.gate.message_tokens(), Some(0));
}

/// ADR-0151, section 6: an abort gives no tokens back for a copy that was
/// exposed and has no report, or one that contradicts it. Here the other lane
/// stays open and would spend them. Nor do they come back when the other copy
/// does, or with the seat.
#[test]
fn an_abort_gives_nothing_back_for_a_copy_that_may_have_left() {
    for report in REPORTS {
        for removed in [false, true] {
            let mut f = exposed_with(report, Some(rate(2)));
            assert_eq!(f.gate.message_tokens(), Some(1), "{report:?}");
            if report == Report::Mismatch {
                assert_eq!(f.gate.abort_cause(1), None, "the other lane is open");
            } else {
                f.close();
                f.gate.between_gates();
            }
            assert_eq!(f.gate.message_tokens(), Some(1), "{report:?}");
            f.cancel(0, 0);
            if removed {
                f.gate.leave_seat(1, None);
            }
            assert_eq!(f.gate.message_tokens(), Some(1), "{report:?} {removed}");
            f.gate.seats_reset(false);
            assert_eq!(f.gate.message_tokens(), Some(1), "{report:?} {removed}");
        }
    }
}

/// What an abort finds exposed and the backend then gives back never left: its
/// tokens come back with it.
#[test]
fn a_copy_that_comes_back_after_an_abort_gives_its_tokens_back() {
    let mut f = Fixture::new(Some(rate(2)));
    f.read(0, &[0, 1]);
    // The socket would block: exposed, and still pending.
    let _ = f.serve(1);
    assert_eq!(f.gate.message_tokens(), Some(1));
    f.close();
    f.gate.between_gates();
    assert_eq!(f.gate.message_tokens(), Some(1), "not known yet");
    f.cancel(0, 0);
    assert_eq!(f.gate.message_tokens(), Some(1), "the other was exposed");
    f.cancel(1, 0);
    assert_eq!(f.gate.message_tokens(), Some(2));
}

/// A seat for each destination and no more.
#[test]
fn the_seats_are_bounded() {
    let mut f = Fixture::new(None);
    assert_eq!(f.gate.take_seat(), Some(2));
    assert_eq!(f.gate.take_seat(), None);
    f.gate.leave_seat(1, None);
    assert_eq!(f.gate.take_seat(), Some(1));
}

impl Fixture {
    fn rows(&self) -> Vec<MembershipRow> {
        let mut rows = CopiedRows::with_room_for(&self.cell);
        let _ = self.cell.try_read_rows(&mut rows).unwrap();
        rows.rows().collect()
    }

    fn unknown_hi(&self) -> (u64, u64) {
        let (_, at) = self.frontier.read(Lane::ZERO);
        (at.resolved, at.unknown_hi)
    }
}

/// ADR-0151, 3.2: what was staged for one membership proves nothing for the next
/// one at the same destination, although the backend reports it as submitted then.
#[test]
fn a_datagram_staged_before_a_join_proves_nothing_for_who_joined() {
    for joins in [false, true] {
        let mut f = Fixture::new(None);
        f.read(0, &[1]);
        if joins {
            f.gate.join_seat(1, address(1), member(1, 2));
        }
        f.accept(2);
        assert_eq!(f.serve(1), 1);
        f.gate.between_gates();
        let frame = u64::from(FRAME);
        let expected = if joins { (frame, frame) } else { (frame, 0) };
        assert_eq!(f.unknown_hi(), expected, "{joins}");
        // What is staged after the join does.
        f.read(0, &[1]);
        f.accept(1);
        assert_eq!(f.serve(1), 1);
        f.gate.between_gates();
        assert_eq!(f.unknown_hi(), (2 * frame, expected.1), "{joins}");
        f.close();
        f.gate.between_gates();
        let rows = f.rows();
        let run = |generation| {
            let row = rows
                .iter()
                .find(|row| row.membership == member(1, generation));
            row.map(|row| (row.served, row.runs[0].map(|run| (run.from(), run.to()))))
        };
        if joins {
            assert_eq!(run(1), Some((false, None)));
            assert_eq!(run(2), Some((true, Some((frame, 2 * frame)))));
        } else {
            assert_eq!(run(1), Some((true, Some((0, 2 * frame)))));
        }
    }
}

/// A copy that is reported after the close is in the rows of the next publication,
/// with the work in flight that it ends.
#[test]
fn the_rows_follow_what_is_reported_after_the_close() {
    let mut f = Fixture::new(None);
    f.read(0, &[0, 1]);
    f.accept(1);
    assert_eq!(f.serve(0), 1);
    f.close();
    f.gate.between_gates();
    let run = |f: &Fixture, seat| {
        let rows = f.rows();
        let row = rows.iter().find(|row| row.membership == member(seat, 1));
        row.unwrap().runs[0].map(|run| (run.from(), run.to()))
    };
    assert_eq!((run(&f, 0), run(&f, 1)), (Some((0, 64)), None));
    f.gate.serve_seat(1);
    f.gate.repair_proven(0, (0, 64), None);
    f.gate.between_gates();
    assert_eq!(run(&f, 1), Some((0, 64)));
    f.cancel(1, 0);
}

/// A membership that the rows refuse gets no proof: a record would name one that no
/// row shows.
#[test]
fn a_membership_without_a_row_proves_nothing() {
    let mut f = Fixture::new(None);
    // The rows have this one at this address already.
    f.gate.join_seat(1, address(0), member(0, 1));
    assert_eq!(f.gate.counts().faults, 1);
    f.read(0, &[1]);
    f.accept(1);
    assert_eq!(f.serve(1), 1);
    f.gate.between_gates();
    assert_eq!(f.unknown_hi(), (64, 64));
}

/// One membership at two addresses: what each of them got is never put together, and
/// the one that has it all proves it. It leaves one address and is there again: that
/// is another row, which begins with nothing.
#[test]
fn one_membership_at_two_addresses_has_two_proofs() {
    let frame = u64::from(FRAME);
    for whole in [false, true] {
        let mut f = Fixture::new(None);
        f.gate.join_seat(1, address(1), member(0, 1));
        assert_eq!(f.gate.counts().faults, 0);
        // One message of two datagrams.
        for (start, seats, bounds) in [(0, &[0, 1][..], (0, 0)), (frame, &[1], (128, 128))] {
            let head = GateHead {
                token: SenderToken::new(0),
                length: frame,
                messages: 1,
                start,
                end: start + frame,
            };
            let (first, last) = bounds;
            f.gate.read(0, head, Some(Bounds { first, last }));
            for &seat in seats {
                // Without the first half at its own address, the second one is alone.
                if seat == 1 && start == 0 && !whole {
                    continue;
                }
                let (staged, token) = f.commit(seat, 0);
                f.gate
                    .stage_seat(&mut f.senders[seat], (seat, 0), staged, token)
                    .unwrap();
            }
            f.gate.read_done(0);
        }
        f.accept(4);
        let sent = f.serve(0) + f.serve(1);
        assert!(sent > 0);
        f.gate.between_gates();
        let unknown = if whole { 0 } else { 2 * frame };
        assert_eq!(f.unknown_hi(), (2 * frame, unknown), "{whole}");
        f.gate.join_seat(1, address(1), member(0, 1));
        assert_eq!(f.gate.counts().faults, 0);
        f.close();
        f.gate.between_gates();
        let rows = f.rows();
        let at = |seat, served| {
            let mut rows = rows.iter();
            let row = rows.find(|row| {
                (row.membership, row.address, row.served) == (member(0, 1), address(seat), served)
            });
            row.unwrap().runs[0].map(|run| (run.from(), run.to()))
        };
        let second = if whole { 0 } else { frame };
        assert_eq!(at(0, true), Some((0, frame)));
        assert_eq!(at(1, false), Some((second, 2 * frame)));
        assert_eq!(at(1, true), None);
    }
}

/// A copy of unknown exposure is no proof.
#[test]
fn an_unknown_report_proves_nothing() {
    let mut f = exposed(Report::Unknown);
    f.cancel(0, 0);
    f.gate.between_gates();
    assert_eq!(f.unknown_hi(), (64, 64));
}

/// A copy that was exposed and has no report may have left, also when its
/// destination was removed before the end.
#[test]
fn a_removal_before_the_end_keeps_what_may_have_left() {
    let mut f = exposed(Report::Missing);
    f.gate.leave_seat(1, None);
    f.close();
    f.gate.between_gates();
    let (state, at) = f.frontier.read(Lane::ZERO);
    assert!(matches!(state, Final::Finished { .. }), "{state:?}");
    assert_eq!(at.sent_hi, 64, "{at:?}");
    f.cancel(0, 0);
}

/// The end leaves a message undecided whose last frame never left, and with it the
/// ones below that it knows no boundary of any more. The final word has what may
/// have left, so these are not `Aborted`.
#[test]
fn the_final_word_says_what_may_have_left() {
    let mut f = exposed(Report::Unknown);
    f.read(0, &[0]);
    f.close();
    f.cancel(0, 0);
    f.gate.between_gates();
    let (state, at) = f.frontier.read(Lane::ZERO);
    assert!(matches!(state, Final::Finished { .. }), "{state:?}");
    assert_eq!((at.resolved, at.sent_hi), (0, 64), "{at:?}");
}

/// A lane that a reset makes read again waits for what it read before: the message
/// can still be sent whole.
#[test]
fn a_new_read_after_a_reset_is_waited_for() {
    let mut f = Fixture::new(None);
    f.read(0, &[0]);
    f.gate.seats_reset(true);
    f.gate.between_gates();
    assert_eq!(f.unknown_hi(), (0, 0));
    f.next_position[0] = 0;
    f.read(0, &[1]);
    f.accept(1);
    assert_eq!(f.serve(1), 1);
    f.gate.between_gates();
    assert_eq!(f.unknown_hi(), (64, 0));
}

/// What lies below the start of a lane is no hole of it.
#[test]
fn a_lane_that_starts_above_zero_has_no_hole_below() {
    let mut f = Fixture::new(None);
    f.gate.start_at(0, 128);
    f.next_position[0] = 128;
    f.read(0, &[0]);
    f.accept(1);
    assert_eq!(f.serve(0), 1);
    f.gate.between_gates();
    assert_eq!(f.unknown_hi(), (192, 0));
}
