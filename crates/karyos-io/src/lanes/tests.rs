// SPDX-License-Identifier: Apache-2.0

//! The lane sender over a sockets endpoint and the scripted `SocketOps`
//! (`quantstratum-docs: karyos/design/lane-sender.md`, "What l2 builds").

use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;

use karyos_protocol::lanes::drr::Stop;

use super::*;
use crate::backend::{
    Authority, Commit, Exposure, GateDecision, InstanceId, SenderToken, TxFrame, TxOptions,
    TxQueueConfig,
};
use crate::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsTx};
use crate::sockets::ops::SendResult;
use crate::sockets::scripted::ScriptedSocket;

/// Datagrams each lane queue may hold.
const BOUND: u16 = 4;

/// A gate that permits every candidate, except a lane closed to the probe
/// or denied at exposure.
#[derive(Debug, Default)]
struct Gate {
    closed: [bool; 4],
    deny_exposure: bool,
    /// Heads reported gone, by kind (submitted, returned, unknown, dropped), without
    /// allocating, and the last one.
    left: [u32; 4],
    last_left: Option<(usize, TxTicket, Left)>,
    /// The last head whose flush contradicted itself.
    contradicted: Option<(usize, TxTicket)>,
    /// Lanes announced as flushed, by lane, without allocating.
    flushing: [u32; 4],
    /// What the rate says of every head: `Paid` for `None`, and `Held` once
    /// an exposure was denied.
    rate: Option<HeadRate>,
    /// The lanes close as an exposure is denied.
    closes: bool,
}

impl SenderGate for Gate {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        if self.deny_exposure {
            self.rate = self.rate.map(|_| HeadRate::Held);
            self.closed = [self.closes; 4];
            GateDecision::Deny
        } else {
            GateDecision::Permit {
                count: NonZeroU16::new(u16::try_from(candidate.tokens.len()).unwrap()).unwrap(),
            }
        }
    }
}

impl LaneGate for Gate {
    fn admits(&mut self, lane: usize) -> bool {
        !self.closed[lane]
    }

    fn rate(&mut self, _lane: usize, _head: Staged) -> HeadRate {
        self.rate.unwrap_or(HeadRate::Paid)
    }

    fn flushing(&mut self, lane: usize) {
        self.flushing[lane] += 1;
    }

    fn left(&mut self, lane: usize, staged: Staged, how: Left) {
        let kind = match how {
            Left::Submitted => 0,
            Left::Returned => 1,
            Left::Unknown => 2,
            Left::Dropped => 3,
        };
        self.left[kind] += 1;
        self.last_left = Some((lane, staged.ticket, how));
    }

    fn contradicted(&mut self, lane: usize, staged: Staged) {
        self.contradicted = Some((lane, staged.ticket));
    }
}

struct Fixture {
    tx: SocketsTx<ScriptedSocket>,
    socket: ScriptedSocket,
    queues: Vec<TxQueueId>,
    route: crate::backend::RouteId,
    sender: LaneSender,
    next_token: u64,
}

impl Fixture {
    /// A sender of `quanta.len()` lanes, each charge at most `max_charge`.
    fn new(quanta: &[u64], max_charge: u64) -> Self {
        let mut config = SocketsConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 7000)));
        config.max_datagram = NonZeroU16::new(256).unwrap();
        config.tx_slots = NonZeroU16::new(16).unwrap();
        config.max_queues = NonZeroU16::new(4).unwrap();
        config.max_routes = NonZeroU16::new(4).unwrap();
        config.max_batch = NonZeroU16::new(8).unwrap();
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, socket).unwrap();
        let (mut tx, _rx) = endpoint.split().unwrap();
        let route = tx
            .add_route(SocketAddr::from((Ipv4Addr::LOCALHOST, 7001)))
            .unwrap();
        let queues: Vec<TxQueueId> = quanta
            .iter()
            .map(|_| {
                tx.open_queue(TxQueueConfig {
                    authority: Authority::FIRST,
                    route,
                    max_pending: NonZeroU16::new(BOUND).unwrap(),
                    etf: None,
                })
                .unwrap()
            })
            .collect();
        let sender = LaneSender::new(
            DrrConfig::new(quanta, max_charge).unwrap(),
            &queues,
            usize::from(BOUND),
        )
        .unwrap();
        Self {
            tx,
            socket: observer,
            queues,
            route,
            sender,
            next_token: 1,
        }
    }

    /// Commits a datagram of `len` bytes charged `charge` to `lane`.
    fn stage(&mut self, lane: usize, len: u16, charge: u64) -> TxTicket {
        let mut frame = self
            .tx
            .claim_tx(self.queues[lane], usize::from(len))
            .unwrap();
        frame.bytes_mut().fill(u8::try_from(lane).unwrap());
        let ticket = frame
            .commit(Commit {
                len: usize::from(len),
                token: SenderToken::new(self.next_token),
                options: TxOptions::none(),
            })
            .unwrap();
        self.next_token += 1;
        self.sender
            .staged(
                lane,
                Staged {
                    ticket,
                    charge,
                    len,
                },
            )
            .unwrap();
        ticket
    }

    /// The kernel accepts the next `count` single-datagram sends.
    fn accept(&self, count: usize) {
        for _ in 0..count {
            self.socket.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
    }

    fn serve(&mut self, gate: &mut Gate, bytes: u64) -> SenderReport {
        self.sender
            .serve(&mut self.tx, gate, Budget { work: 64, bytes })
    }
}

impl Drop for Fixture {
    /// Returns every item still pending: a TX half refuses to be dropped
    /// with pending items.
    fn drop(&mut self) {
        let mut report = TxReport::new();
        for queue in self.queues.clone() {
            while let Ok(outcome) = self.tx.cancel_pending(queue, &mut report) {
                while report.pop_front().is_some() {}
                if !outcome.more {
                    break;
                }
            }
        }
    }
}

fn served(report: &SenderReport) -> [u64; 2] {
    [
        report.drr.lanes[0].served_bytes,
        report.drr.lanes[1].served_bytes,
    ]
}

#[test]
fn backlogged_lanes_are_served_by_their_quanta() {
    let mut f = Fixture::new(&[200, 100], 100);
    for _ in 0..4 {
        f.stage(0, 100, 100);
    }
    for _ in 0..2 {
        f.stage(1, 80, 100);
    }
    f.accept(6);
    let report = f.serve(&mut Gate::default(), 600);
    // Two rounds: lane 0 twice its quantum's worth per round, lane 1 once.
    assert_eq!(served(&report), [400, 200]);
    assert_eq!(report.failure, None);
    assert_eq!(f.socket.send_calls(), 6, "one datagram per flush");
    assert_eq!(
        (f.sender.pending(0), f.sender.pending(1)),
        (Some(0), Some(0))
    );
}

#[test]
fn a_full_or_closed_lane_never_blocks_another() {
    let mut f = Fixture::new(&[100, 100], 100);
    for _ in 0..BOUND {
        f.stage(0, 50, 64);
    }
    // Lane 0's queue and record are full; lane 1 still stages and sends.
    let ticket = f.stage(1, 50, 64);
    assert_eq!(
        f.sender.staged(
            0,
            Staged {
                ticket,
                charge: 64,
                len: 50
            }
        ),
        Err(StageError::Full { lane: 0 })
    );
    f.accept(1);
    let mut gate = Gate::default();
    gate.closed[0] = true;
    let report = f.serve(&mut gate, 1000);
    assert_eq!(served(&report), [0, 64]);
    assert_eq!(f.sender.pending(0), Some(usize::from(BOUND)));
}

/// LS-4: a socket without room stops the call on the next lane: the
/// blocked lane forfeits and no round is counted, so a socket that never
/// has room for one lane's quantum still lets the other lane send.
#[test]
fn persistent_backpressure_still_rotates_the_lanes() {
    let mut f = Fixture::new(&[200, 200], 100);
    for _ in 0..2 {
        f.stage(0, 50, 64);
        f.stage(1, 50, 64);
    }
    // Unscripted sends answer EAGAIN.
    let first = f.serve(&mut Gate::default(), 1000);
    assert_eq!(first.drr.stop, Stop::Backpressure { lane: 0 });
    assert_eq!(first.drr.rounds, 0);
    assert_eq!(first.drr.lanes[0].forfeited, 200);
    assert_eq!(f.socket.send_calls(), 1, "no other lane is tried");
    // The next call starts on lane 1; one send has room.
    f.accept(1);
    let second = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&second), [0, 64]);
    assert_eq!(second.drr.stop, Stop::Backpressure { lane: 1 });
    assert_eq!(
        (f.sender.pending(0), f.sender.pending(1)),
        (Some(2), Some(1))
    );
}

#[test]
fn an_exposure_denied_by_the_gate_is_not_served() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    let mut gate = Gate {
        deny_exposure: true,
        ..Gate::default()
    };
    let report = f.serve(&mut gate, 1000);
    assert_eq!(served(&report), [0, 0]);
    assert_eq!(report.drr.lanes[0].failed, 1);
    assert_eq!(f.socket.send_calls(), 0);
    assert_eq!(f.sender.pending(0), Some(1));
}

#[test]
fn an_unproven_exposure_suspends_its_lane_and_spends_budget() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    f.socket.push_send(SendResult::OutOfAbi { proven: 0 });
    f.accept(1);
    let mut gate = Gate::default();
    let report = f.serve(&mut gate, 1000);
    assert_eq!(gate.left, [1, 0, 1, 0], "lane 1 submitted, lane 0 unknown");
    assert_eq!(report.drr.lanes[0].uncertain_bytes, 64);
    assert_eq!(served(&report), [0, 64]);
    assert_eq!(f.sender.suspended(0), Some(true));
    assert_eq!(report.failure, None, "the other lane goes on");
    // Its next item waits: the lane is never served past the uncertain one
    // (sockets also faulted its queue, which only an endpoint reset
    // clears), while the other lane goes on.
    assert_eq!(f.sender.pending(0), Some(1));
    f.stage(1, 50, 64);
    f.accept(1);
    let report = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&report), [0, 64]);
    assert_eq!(f.sender.pending(0), Some(1));
    assert_eq!(f.socket.send_calls(), 3, "lane 0 was never flushed again");
}

#[test]
fn an_uncertain_charge_counts_against_the_byte_budget() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    f.socket.push_send(SendResult::OutOfAbi { proven: 0 });
    f.accept(1);
    // 64 uncertain leave 36 bytes, below lane 1's head.
    let report = f.serve(&mut Gate::default(), 100);
    assert_eq!(report.drr.lanes[0].uncertain_bytes, 64);
    assert_eq!(
        report.drr.stop,
        Stop::BytesLimited {
            lane: 1,
            charge: 64
        }
    );
    assert_eq!(served(&report), [0, 0]);
}

#[test]
fn serving_allocates_nothing() {
    let mut f = Fixture::new(&[200, 100], 100);
    for _ in 0..4 {
        f.stage(0, 100, 100);
    }
    f.stage(1, 80, 100);
    f.accept(5);
    let mut gate = Gate::default();
    let (report, allocations) = karyos_sys::alloc_count::count(|| f.serve(&mut gate, 1000));
    assert_eq!(served(&report), [400, 100]);
    assert_eq!(allocations, 0);
}

#[test]
fn a_length_above_its_charge_is_refused() {
    let mut f = Fixture::new(&[100, 100], 100);
    let ticket = f.stage(0, 50, 64);
    assert_eq!(
        f.sender.staged(
            1,
            Staged {
                ticket,
                charge: 40,
                len: 50
            }
        ),
        Err(StageError::LengthAboveCharge {
            len: 50,
            charge: 40
        })
    );
}

/// A lane whose queue the control path closed waits for `reopen`; the
/// other lane goes on, and the reopened lane is served again.
#[test]
fn a_closed_queue_holds_its_lane_until_reopened() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    let mut report = TxReport::new();
    let closed = f.tx.close_queue(f.queues[0], &mut report);
    assert!(closed.is_ok(), "{closed:?}");
    while report.pop_front().is_some() {}
    f.accept(1);
    let first = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&first), [0, 64]);
    assert_eq!(f.sender.needs_control(0), Some(true));
    let queue =
        f.tx.open_queue(TxQueueConfig {
            authority: Authority::FIRST,
            route: f.route,
            max_pending: NonZeroU16::new(BOUND).unwrap(),
            etf: None,
        })
        .unwrap();
    f.queues[0] = queue;
    f.sender.reopen(0, queue);
    f.stage(0, 50, 64);
    f.accept(1);
    let second = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&second), [64, 0]);
}

/// Refills every lane's record to its bound with datagrams of `charge`.
fn refill(f: &mut Fixture, lanes: usize, charge: u64) {
    for lane in 0..lanes {
        while f.sender.pending(lane).unwrap() < usize::from(BOUND) {
            f.stage(lane, u16::try_from(charge).unwrap(), charge);
        }
    }
}

/// The lane-sender bound (lane-sender.md): a lane that stays eligible is
/// served at least `k * Q - D_max` charged bytes over `k` completed visits,
/// `D_max` being the largest datagram charge, with the other lanes
/// backlogged. A visit that a budget left open is credited and not completed.
#[test]
fn a_continuously_eligible_lane_gets_k_quanta_less_d_max() {
    const D_MAX: u64 = 96;
    let quanta = [150, 100];
    let mut f = Fixture::new(&quanta, D_MAX);
    let (mut served_bytes, mut credits) = (0u64, 0u64);
    for call in 0..12u64 {
        refill(&mut f, 2, if call % 2 == 0 { D_MAX } else { 64 });
        f.accept(8);
        // A budget that ends visits at varying points.
        let report = f.serve(&mut Gate::default(), 97 + call * 13);
        served_bytes += report.drr.lanes[0].served_bytes;
        credits += report.drr.lanes[0].credits;
        assert_eq!(report.failure, None);
        let drr = f.sender.drr();
        let open = drr.cursor() == 0 && drr.in_visit();
        let completed = credits - u64::from(open);
        assert!(
            served_bytes + D_MAX >= completed * quanta[0],
            "call {call}: {served_bytes} served over {completed} visits"
        );
    }
    assert!(credits >= 4, "lane 0 was visited");
}

/// The order of the datagrams sent is the DRR's, whatever the split of the
/// work into calls.
#[test]
fn the_send_order_is_the_same_under_any_split_into_calls() {
    let order = |work: u32| -> Vec<u8> {
        let mut f = Fixture::new(&[200, 100, 150], 100);
        for lane in 0..3 {
            for charge in [100, 60, 40, 80] {
                f.stage(lane, u16::try_from(charge).unwrap(), charge);
            }
        }
        f.accept(12);
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = std::sync::Arc::clone(&sent);
        f.socket.set_send_hook(Box::new(move |_, datagrams| {
            record
                .lock()
                .unwrap()
                .extend(datagrams.iter().map(|datagram| datagram[0]));
        }));
        for _ in 0..200 {
            let _ = f.sender.serve(
                &mut f.tx,
                &mut Gate::default(),
                Budget {
                    work,
                    bytes: u64::MAX,
                },
            );
        }
        std::mem::take(&mut *sent.lock().unwrap())
    };
    let whole = order(u32::MAX);
    assert_eq!(whole.len(), 12);
    for work in [1, 2, 3, 5] {
        assert_eq!(order(work), whole, "work {work} per call");
    }
}

/// A send fault holds its lane; `retry_queue` clears it on the same queue,
/// which keeps its pending items, so the lane keeps its staged records and
/// its faulted head is sent again: nothing is staged twice.
#[test]
fn a_cleared_send_fault_retries_the_same_head() {
    let mut f = Fixture::new(&[100, 100], 100);
    let head = f.stage(0, 50, 64);
    f.socket
        .push_send(SendResult::Error(crate::sockets::ops::Errno::ACCES));
    let first = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&first), [0, 0]);
    assert_eq!(f.sender.needs_control(0), Some(true));
    assert_eq!(f.sender.pending(0), Some(1));
    f.tx.retry_queue(f.queues[0]).unwrap();
    f.sender.retry(0);
    f.accept(1);
    let second = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&second), [64, 0]);
    assert_eq!(f.sender.pending(0), Some(0));
    assert!(!f.tx.is_pending(head));
}

/// `EINTR` and `ECONNREFUSED` are not lane conditions: the lane stays
/// eligible, nothing is forfeited and the retry costs one work unit each.
#[test]
fn interrupted_and_peer_errors_keep_the_lane_eligible() {
    use crate::sockets::ops::Errno;
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.socket.push_send(SendResult::Error(Errno::INTR));
    f.socket.push_send(SendResult::Error(Errno::CONNREFUSED));
    f.accept(1);
    let report = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&report), [64, 0]);
    assert_eq!(report.drr.lanes[0].failed, 2);
    // Only the residual once the lane emptied after serving: the retries
    // forfeited nothing and took no second quantum.
    assert_eq!(report.drr.lanes[0].forfeited, 100 - 64);
    assert_eq!(report.drr.lanes[0].credits, 1);
    assert_eq!(report.failure, None);
}

/// `cancel` returns a lane's staged items, the one the kernel refused
/// first included, through the gate as `Returned`, in order, and leaves
/// the other lanes' items staged.
#[test]
fn cancel_returns_a_lanes_staged_items_through_the_gate() {
    let mut f = Fixture::new(&[100, 100], 100);
    let first = f.stage(0, 50, 64);
    let second = f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    // Unscripted: the kernel refuses the first offer (would block).
    let mut gate = Gate::default();
    let _ = f.serve(&mut gate, 1000);
    assert_eq!(f.sender.pending(0), Some(2));
    f.sender.cancel(&mut f.tx, 0, &mut gate).unwrap();
    assert_eq!(f.sender.pending(0), Some(0));
    assert_eq!(gate.left, [0, 2, 0, 0]);
    assert_eq!(gate.last_left, Some((0, second, Left::Returned)));
    assert_ne!(first, second);
    assert_eq!(f.sender.pending(1), Some(1), "another lane is untouched");
}

/// `ENOBUFS` is backpressure, as `EAGAIN`.
#[test]
fn no_buffers_is_backpressure() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    f.socket
        .push_send(SendResult::Error(crate::sockets::ops::Errno::NOBUFS));
    let report = f.serve(&mut Gate::default(), 1000);
    assert_eq!(report.drr.stop, Stop::Backpressure { lane: 0 });
    assert_eq!(f.socket.send_calls(), 1);
}

/// An OS failure stops the half: the call halts at once with a backend
/// failure, no other lane is tried and no deficit is forfeited.
#[test]
fn an_os_failure_halts_the_call() {
    let mut f = Fixture::new(&[100, 100], 100);
    f.stage(0, 50, 64);
    f.stage(1, 50, 64);
    f.socket
        .push_send(SendResult::Error(crate::sockets::ops::Errno::BADF));
    let report = f.serve(&mut Gate::default(), 1000);
    assert!(
        matches!(
            report.failure,
            Some(SenderFailure::Backend {
                lane: 0,
                stop: FlushStop::Failed(_)
            })
        ),
        "{:?}",
        report.failure
    );
    assert_eq!(report.drr.stop, Stop::Halted { lane: 0 });
    assert_eq!(report.drr.lanes[0].forfeited, 0);
    assert_eq!(f.socket.send_calls(), 1, "no other lane is tried");
    // The half stays stopped until the reset.
    f.accept(1);
    let again = f.serve(&mut Gate::default(), 1000);
    assert_eq!(served(&again), [0, 0]);
}

/// A backend that answers a scripted reply per flush, for the rows the
/// sockets flush never produces (`Returned`) or produces only through
/// endpoint state (`NotActive`), and for the invariant and caller rows.
pub(in crate::lanes) mod fake {
    use std::collections::VecDeque;
    use std::num::NonZeroU64;

    use super::super::*;
    use crate::backend::{
        BackendEpoch, CancelOutcome, ClaimError, Commit, CommitRejected, CompletionHandler,
        CompletionOutcome, FlushOutcome, InstanceId, QueueError, ReturnReason, SenderToken, Spent,
        SubmissionId, TxEntry, TxFrame,
    };

    pub(in crate::lanes) struct NoFrame;

    impl TxFrame for NoFrame {
        fn capacity(&self) -> usize {
            0
        }
        fn bytes_mut(&mut self) -> &mut [u8] {
            &mut []
        }
        fn commit(self, _: Commit) -> Result<TxTicket, CommitRejected<Self>> {
            Err(CommitRejected {
                frame: self,
                error: crate::backend::CommitError::NotActive,
            })
        }
    }

    /// One flush's answer: the entry's outcome and ticket, if any, and the
    /// stop.
    pub(in crate::lanes) type Reply = (Option<(TxItemOutcome, TxTicket)>, FlushStop);

    #[derive(Default)]
    pub(in crate::lanes) struct Fake {
        pub(in crate::lanes) replies: VecDeque<Reply>,
        pub(in crate::lanes) flushes: u32,
    }

    pub(in crate::lanes) fn ticket(slot: u32) -> TxTicket {
        TxTicket::new(SubmissionId::new(
            InstanceId::FIRST,
            BackendEpoch::FIRST,
            slot,
            NonZeroU64::MIN,
        ))
    }

    pub(in crate::lanes) fn queue(index: u16) -> TxQueueId {
        TxQueueId::new(BackendEpoch::FIRST, index, std::num::NonZeroU32::MIN)
    }

    impl TxBackend for Fake {
        type Frame<'a> = NoFrame;

        fn claim_tx(&mut self, _: TxQueueId, _: usize) -> Result<NoFrame, ClaimError> {
            Err(ClaimError::NotActive)
        }

        fn flush<G: SenderGate>(
            &mut self,
            request: FlushRequest,
            _: &mut G,
            report: &mut TxReport,
        ) -> FlushOutcome {
            self.flushes += 1;
            let (entry, stop) = self
                .replies
                .pop_front()
                .unwrap_or((None, FlushStop::QueueEmpty));
            if let Some((outcome, ticket)) = entry {
                let mut writer = report.writer().unwrap();
                writer
                    .push(TxEntry {
                        ticket,
                        token: SenderToken::new(1),
                        len: u16::try_from(request.max_bytes).unwrap(),
                        outcome,
                        late: false,
                    })
                    .unwrap();
            }
            FlushOutcome {
                submitted: 0,
                bytes: 0,
                spent: Spent::default(),
                stop,
            }
        }

        fn poll_completions<H: CompletionHandler>(
            &mut self,
            _: crate::backend::Budget,
            _: &mut H,
        ) -> CompletionOutcome {
            CompletionOutcome::default()
        }

        fn cancel_pending(
            &mut self,
            _: TxQueueId,
            _: &mut TxReport,
        ) -> Result<CancelOutcome, QueueError> {
            Err(QueueError::NotActive)
        }
    }

    pub(in crate::lanes) const RETURNED: TxItemOutcome = TxItemOutcome::Returned {
        reason: ReturnReason::Cancelled,
    };
}

/// A sender of two lanes over the fake backend, one item of charge 64 per
/// lane, tickets 0 and 1.
fn faked(replies: Vec<fake::Reply>) -> (LaneSender, fake::Fake) {
    let mut sender = LaneSender::new(
        DrrConfig::new(&[100, 100], 100).unwrap(),
        &[fake::queue(0), fake::queue(1)],
        4,
    )
    .unwrap();
    for (lane, slot) in [(0, 0), (0, 2), (1, 1)] {
        sender
            .staged(
                lane,
                Staged {
                    ticket: fake::ticket(slot),
                    charge: 64,
                    len: 50,
                },
            )
            .unwrap();
    }
    let backend = fake::Fake {
        replies: replies.into(),
        flushes: 0,
    };
    (sender, backend)
}

fn serve_faked(sender: &mut LaneSender, backend: &mut fake::Fake) -> SenderReport {
    serve_faked_with(sender, backend, &mut Gate::default())
}

fn serve_faked_with(
    sender: &mut LaneSender,
    backend: &mut fake::Fake,
    gate: &mut Gate,
) -> SenderReport {
    sender.serve(
        backend,
        gate,
        Budget {
            work: 16,
            bytes: 1000,
        },
    )
}

/// A `Returned` head left its queue without exposure: it is not service,
/// its record goes, and the lane's next head is served.
#[test]
fn a_returned_head_is_dropped_and_the_next_one_served() {
    const SUBMITTED: TxItemOutcome = TxItemOutcome::Submitted {
        release: crate::backend::Release::AtSubmission,
    };
    let (mut sender, mut backend) = faked(vec![
        (Some((fake::RETURNED, fake::ticket(0))), FlushStop::Exposed),
        (Some((SUBMITTED, fake::ticket(2))), FlushStop::Exposed),
    ]);
    let mut gate = Gate::default();
    let report = serve_faked_with(&mut sender, &mut backend, &mut gate);
    assert_eq!(report.drr.lanes[0].served_bytes, 64);
    assert_eq!(report.drr.lanes[0].failed, 1);
    assert_eq!(sender.pending(0), Some(0));
    // The gate hears of each flush before it and of each head that left,
    // as it left.
    assert_eq!(gate.flushing, [2, 1, 0, 0]);
    assert_eq!(gate.left, [1, 1, 0, 0]);
    assert_eq!(gate.last_left, Some((0, fake::ticket(2), Left::Submitted)));
}

/// A flush that returns a head because its caller or its endpoint took it back
/// reports it so to the gate, and not as lost on the way (karyos#1634).
#[test]
fn a_head_that_was_taken_back_is_returned_and_not_dropped() {
    use crate::backend::ReturnReason;

    for reason in [
        ReturnReason::Cancelled,
        ReturnReason::QueueClosed,
        ReturnReason::Reset,
    ] {
        let returned = TxItemOutcome::Returned { reason };
        let submitted = TxItemOutcome::Submitted {
            release: crate::backend::Release::AtSubmission,
        };
        let (mut sender, mut backend) = faked(vec![
            (Some((returned, fake::ticket(0))), FlushStop::Exposed),
            (Some((submitted, fake::ticket(2))), FlushStop::Exposed),
        ]);
        let mut gate = Gate::default();
        let report = serve_faked_with(&mut sender, &mut backend, &mut gate);
        assert_eq!(report.drr.lanes[0].served_bytes, 64, "{reason:?}");
        assert_eq!(gate.left, [1, 1, 0, 0], "{reason:?}");
    }
}

/// R-CORE-44: a backend that resolves neighbours itself returns a frame
/// whose next hop is unresolved, or whose neighbour table is full, with
/// that reason: the entry comes back intact (its ticket, token and
/// length), it is not service, and the lane's next head is served.
#[test]
fn a_head_returned_for_its_neighbour_is_dropped_and_the_next_one_served() {
    const SUBMITTED: TxItemOutcome = TxItemOutcome::Submitted {
        release: crate::backend::Release::AtSubmission,
    };
    for reason in [
        crate::backend::ReturnReason::NeighbourUnresolved,
        crate::backend::ReturnReason::NeighbourTableFull,
        crate::backend::ReturnReason::LinkDown,
    ] {
        let (mut sender, mut backend) = faked(vec![
            (
                Some((TxItemOutcome::Returned { reason }, fake::ticket(0))),
                FlushStop::Exposed,
            ),
            (Some((SUBMITTED, fake::ticket(2))), FlushStop::Exposed),
        ]);
        let mut gate = Gate::default();
        let report = serve_faked_with(&mut sender, &mut backend, &mut gate);
        assert_eq!(report.drr.lanes[0].served_bytes, 64, "{reason:?}");
        assert_eq!(report.drr.lanes[0].failed, 1, "{reason:?}");
        assert_eq!(sender.pending(0), Some(0), "{reason:?}");
        assert_eq!(gate.left, [1, 0, 0, 1], "{reason:?}");
    }
    // The report entry a backend writes carries the frame back whole.
    let mut report = TxReport::new();
    let returned = crate::backend::TxEntry {
        ticket: fake::ticket(4),
        token: SenderToken::new(7),
        len: 1200,
        outcome: TxItemOutcome::Returned {
            reason: crate::backend::ReturnReason::NeighbourUnresolved,
        },
        late: false,
    };
    report.writer().unwrap().push(returned).unwrap();
    assert_eq!(report.pop_front(), Some(returned));
}

/// An endpoint resetting or retired (`Queue(NotActive)`) stops the call as
/// backpressure and reports it.
#[test]
fn an_inactive_endpoint_stops_the_call() {
    let (mut sender, mut backend) = faked(vec![(
        None,
        FlushStop::Queue(crate::backend::QueueError::NotActive),
    )]);
    let report = serve_faked(&mut sender, &mut backend);
    assert!(report.inactive);
    assert_eq!(report.drr.stop, Stop::Backpressure { lane: 0 });
    assert_eq!(backend.flushes, 1, "no other lane is tried");
}

/// A row's expected failure.
type Expected = fn(&Option<SenderFailure>) -> bool;

/// Flush stops that contradict the sender's records are invariant
/// failures, and caller misuse is a sender failure; each halts the call.
#[test]
fn invariant_and_sender_rows_halt_the_call() {
    let rows: [(fake::Reply, Expected); 5] = [
        ((None, FlushStop::QueueEmpty), |f| {
            matches!(f, Some(SenderFailure::Invariant { lane: 0, .. }))
        }),
        ((None, FlushStop::HeadExceedsBudget { head_len: 50 }), |f| {
            matches!(f, Some(SenderFailure::Invariant { lane: 0, .. }))
        }),
        (
            (
                Some((
                    TxItemOutcome::Submitted {
                        release: crate::backend::Release::AtSubmission,
                    },
                    fake::ticket(9),
                )),
                FlushStop::Exposed,
            ),
            |f| matches!(f, Some(SenderFailure::Invariant { lane: 0, .. })),
        ),
        ((None, FlushStop::ReportNotEmpty), |f| {
            matches!(f, Some(SenderFailure::Sender { lane: 0, .. }))
        }),
        (
            (
                None,
                FlushStop::GateError {
                    permitted: 2,
                    offered: 1,
                },
            ),
            |f| matches!(f, Some(SenderFailure::Sender { lane: 0, .. })),
        ),
    ];
    for (reply, expected) in rows {
        let (mut sender, mut backend) = faked(vec![reply]);
        let mut gate = Gate::default();
        let report = serve_faked_with(&mut sender, &mut backend, &mut gate);
        assert!(expected(&report.failure), "{reply:?}: {:?}", report.failure);
        // The gate hears of the head that it can no longer take for unsent.
        let invariant = matches!(report.failure, Some(SenderFailure::Invariant { .. }));
        let head = invariant.then(|| (0, fake::ticket(0)));
        assert_eq!(gate.contradicted, head, "{reply:?}");
        assert_eq!(gate.left, [0; 4], "{reply:?}");
        assert_eq!(report.drr.stop, Stop::Halted { lane: 0 }, "{reply:?}");
        assert_eq!(backend.flushes, 1, "{reply:?}");
    }
}

/// karyos#1644: a denial at the flush for the rate alone holds the lane: it
/// keeps its deficit and its visit and goes on in the next call. Any other
/// denial leaves it ineligible for the call, also when the rate holds the head
/// too.
#[test]
fn only_a_denial_for_the_rate_holds_a_lane() {
    for (rate, closes, held) in [
        (Some(HeadRate::Payable), false, true),
        (Some(HeadRate::Payable), true, false),
        (None, false, false),
    ] {
        let mut f = Fixture::new(&[100, 100], 100);
        f.stage(0, 50, 64);
        let mut gate = Gate {
            deny_exposure: true,
            rate,
            closes,
            ..Gate::default()
        };
        let report = f.serve(&mut gate, 1000);
        assert_eq!(report.drr.stop, Stop::Idle);
        assert_eq!(report.drr.lanes[0].credits, 1);
        assert_eq!(report.drr.lanes[0].forfeited, if held { 0 } else { 100 });
        assert_eq!(f.sender.drr().waiting(), held.then_some(0));
        gate = Gate {
            rate,
            ..Gate::default()
        };
        f.accept(1);
        let report = f.serve(&mut gate, 1000);
        assert_eq!(served(&report), [64, 0]);
        assert_eq!(report.drr.lanes[0].credits, u64::from(!held));
    }
}

/// karyos#1644: a visit whose next head is above its deficit ends with the
/// datagram before it, though the call has no work left.
#[test]
fn a_visit_ends_before_the_next_call() {
    for (next, cursor) in [(64, 1), (36, 0)] {
        let mut f = Fixture::new(&[100, 100], 100);
        f.stage(0, 30, 64);
        f.stage(0, 30, next);
        f.accept(1);
        let budget = Budget {
            work: 1,
            bytes: 1000,
        };
        let report = f.sender.serve(&mut f.tx, &mut Gate::default(), budget);
        assert_eq!(served(&report), [64, 0]);
        assert_eq!(f.sender.drr().cursor(), cursor);
        assert_eq!(f.sender.drr().deficit(0), Some(36));
    }
}
