// SPDX-License-Identifier: Apache-2.0

//! A backend written outside `karyos-io`, with public items only
//! (`quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`, decision
//! 12; karyos#1566): it makes tickets, fills reports, lends datagrams and is
//! used through [`TxHalf`] and [`RxHalf`]. It sends nothing: what is
//! flushed goes to a shared buffer that its RX half reads. [`Port`] is the
//! [`Backend`] over these halves, which are not `Send`: like a device, it
//! opens once, and its reset waits for the device within a bound.

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::rc::Rc;

use karyos_io::backend::driver::{
    Backend, BufferSize, CapabilitySnapshot, ClockInfo, CopyMode, EndpointRequest,
    ObservationPoints, Platform, Progress, QueueAssignment, RxBack, RxHalf, Seat, Seats, TxBack,
    TxHalf,
};
use karyos_io::backend::{
    Authority, BackendEpoch, BackendFailure, BorrowRejected, Budget, CancelOutcome,
    CapabilityState, ClaimError, ClockDomain, ClockEpoch, Commit, CommitError, CommitRejected,
    CompletionHandler, CompletionOutcome, EtfQueue, Exposure, FlushOutcome, FlushRequest,
    FlushStop, GateDecision, InstanceId, OpenError, PathId, PendingCause, QueueError, Reason,
    Release, ReturnReason, RouteError, RouteId, RxBackend, RxDatagram, RxDrop, RxHandler,
    RxOutcome, RxStop, SenderGate, SenderToken, Spent, SubmissionId, TX_REPORT_CAPACITY, TxBackend,
    TxEntry, TxFrame, TxItemOutcome, TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::lanes::routes::{RoutedLaneSender, RoutedStaged, Routes};
use karyos_io::lanes::{LaneGate, LaneSender, Left, SenderReport, Staged};
use karyos_io::sockets::SocketsBackend;
use karyos_io::sockets::backend::Sockets;
use karyos_io::sockets::endpoint::{EtfDrainError, SocketsConfig};
use karyos_io::sockets::errqueue::ErrEntry;
use karyos_io::sockets::ops::{Errno, RecvResult, SharedRecv};
use karyos_protocol::lanes::drr;
use karyos_sys::log_buffer::ReadLease;

const MAX_DATAGRAM: u16 = 256;
const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 4001);

/// What the TX half flushed and the RX half has not lent yet. Its `Rc`
/// makes both halves stay on one thread, which the traits allow.
type Wire = Rc<RefCell<VecDeque<Vec<u8>>>>;

struct Pending {
    ticket: TxTicket,
    token: SenderToken,
    bytes: Vec<u8>,
}

impl Pending {
    fn entry(&self, outcome: TxItemOutcome) -> TxEntry {
        TxEntry {
            ticket: self.ticket,
            token: self.token,
            len: u16::try_from(self.bytes.len()).unwrap(),
            outcome,
            late: false,
        }
    }
}

/// One route and one queue at most.
struct Tx {
    snapshot: CapabilitySnapshot,
    route: Option<RouteId>,
    queue: Option<TxQueueConfig>,
    pending: VecDeque<Pending>,
    claims: u64,
    wire: Wire,
    /// Down: the endpoint stays open and waits for the link.
    link_down: bool,
}

struct Rx {
    snapshot: CapabilitySnapshot,
    wire: Wire,
}

struct Frame<'a> {
    tx: &'a mut Tx,
    bytes: Vec<u8>,
}

fn halves() -> (Tx, Rx) {
    let snapshot = CapabilitySnapshot {
        instance: InstanceId::FIRST,
        epoch: BackendEpoch::FIRST,
        platform: Platform::current(),
        copy_mode: CopyMode::Staged,
        local: LOCAL,
        interface: None,
        queue_assignment: QueueAssignment::KernelSelected,
        max_datagram: MAX_DATAGRAM,
        observation_points: ObservationPoints {
            send_return: false,
            recv_return: false,
        },
        clock: ClockInfo {
            domain: ClockDomain::HostMonotonic,
            epoch: ClockEpoch::new(1),
            granularity_ns: 1,
        },
        dont_fragment: CapabilityState::Active,
        tx_batch: CapabilityState::NotRequested,
        rx_batch: CapabilityState::NotRequested,
        gso: CapabilityState::NotRequested,
        gro: CapabilityState::NotRequested,
        kernel_stamps: CapabilityState::NotRequested,
        hardware_stamps: CapabilityState::NotRequested,
        busy_poll: CapabilityState::NotRequested,
        user_observations: CapabilityState::NotRequested,
        send_buffer: BufferSize::NOT_REQUESTED,
        recv_buffer: BufferSize::NOT_REQUESTED,
        multicast: None,
        enobufs_reported: false,
    };
    let wire = Wire::default();
    let tx = Tx {
        snapshot,
        route: None,
        queue: None,
        pending: VecDeque::new(),
        claims: 0,
        wire: Rc::clone(&wire),
        link_down: false,
    };
    (tx, Rx { snapshot, wire })
}

fn queue_id() -> TxQueueId {
    TxQueueId::new(BackendEpoch::FIRST, 0, NonZeroU32::MIN)
}

impl Tx {
    fn known(&self, queue: TxQueueId) -> Result<TxQueueConfig, QueueError> {
        self.queue
            .filter(|_| queue == queue_id())
            .ok_or(QueueError::UnknownQueue)
    }

    /// Returns pending items, one report at a time.
    fn give_back(
        &mut self,
        report: &mut TxReport,
        reason: ReturnReason,
    ) -> Result<CancelOutcome, QueueError> {
        let mut writer = report.writer().ok_or(QueueError::ReportNotEmpty)?;
        let mut returned = 0;
        while let Some(item) = self.pending.front() {
            if writer
                .push(item.entry(TxItemOutcome::Returned { reason }))
                .is_err()
            {
                break;
            }
            let _ = self.pending.pop_front();
            returned += 1;
        }
        Ok(CancelOutcome {
            returned,
            more: !self.pending.is_empty(),
        })
    }
}

impl TxFrame for Frame<'_> {
    fn capacity(&self) -> usize {
        self.bytes.len()
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn commit(mut self, commit: Commit) -> Result<TxTicket, CommitRejected<Self>> {
        let capacity = self.bytes.len();
        let error = match commit.len {
            0 => Some(CommitError::Empty),
            len if len > capacity => Some(CommitError::LengthExceedsClaim { len, capacity }),
            _ if !commit.options.is_none() => Some(CommitError::UnsupportedOption),
            _ => None,
        };
        if let Some(error) = error {
            return Err(CommitRejected { frame: self, error });
        }
        self.bytes.truncate(commit.len);
        // One slot: the generation alone tells its claims apart.
        let ticket = TxTicket::new(SubmissionId::new(
            self.tx.snapshot.instance,
            self.tx.snapshot.epoch,
            0,
            NonZeroU64::new(self.tx.claims).unwrap(),
        ));
        self.tx.pending.push_back(Pending {
            ticket,
            token: commit.token,
            bytes: self.bytes,
        });
        Ok(ticket)
    }
}

impl TxBackend for Tx {
    type Frame<'a> = Frame<'a>;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Frame<'_>, ClaimError> {
        if self.link_down {
            return Err(ClaimError::NotActive);
        }
        let config = self.known(queue).map_err(|_| ClaimError::UnknownQueue)?;
        if len == 0 {
            return Err(ClaimError::Empty);
        }
        if len > usize::from(MAX_DATAGRAM) {
            return Err(ClaimError::TooLarge {
                len,
                max: MAX_DATAGRAM,
            });
        }
        if self.pending.len() >= usize::from(config.max_pending.get()) {
            return Err(ClaimError::QueueFull {
                max_pending: config.max_pending.get(),
            });
        }
        self.claims += 1;
        Ok(Frame {
            tx: self,
            bytes: vec![0; len],
        })
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        let mut outcome = FlushOutcome {
            submitted: 0,
            bytes: 0,
            spent: Spent::default(),
            stop: FlushStop::Exposed,
        };
        let config = match self.known(request.queue) {
            Ok(config) => config,
            Err(error) => {
                outcome.stop = FlushStop::Queue(error);
                return outcome;
            }
        };
        let Some(mut writer) = report.writer() else {
            outcome.stop = FlushStop::ReportNotEmpty;
            return outcome;
        };
        let most = TX_REPORT_CAPACITY.min(usize::from(request.max_datagrams.get()));
        let (mut tokens, mut lengths) = (Vec::new(), Vec::new());
        // A head prefix within `max_bytes`, that many bytes included.
        let mut room = request.max_bytes;
        for item in self.pending.iter().take(most) {
            let len = u16::try_from(item.bytes.len()).unwrap();
            let Some(left) = room.checked_sub(u32::from(len)) else {
                break;
            };
            room = left;
            tokens.push(item.token);
            lengths.push(len);
        }
        let offered = tokens.len();
        if self.link_down {
            let reason = ReturnReason::LinkDown;
            for item in self.pending.drain(..offered) {
                let entry = item.entry(TxItemOutcome::Returned { reason });
                writer.push(entry).unwrap();
            }
            outcome.stop = FlushStop::Queue(QueueError::NotActive);
            return outcome;
        }
        if offered == 0 {
            outcome.stop = self.pending.front().map_or(FlushStop::QueueEmpty, |item| {
                FlushStop::HeadExceedsBudget {
                    head_len: u16::try_from(item.bytes.len()).unwrap(),
                }
            });
            return outcome;
        }
        let decision = gate.check(&Exposure {
            authority: config.authority,
            route: config.route,
            epoch: self.snapshot.epoch,
            tokens: &tokens,
            lengths: &lengths,
        });
        let permitted = match decision {
            // A broken gate: nothing is exposed, as after a denial.
            GateDecision::Permit { count } if usize::from(count.get()) > offered => {
                outcome.stop = FlushStop::GateError {
                    permitted: count.get(),
                    offered: u16::try_from(offered).unwrap(),
                };
                0
            }
            GateDecision::Permit { count } => usize::from(count.get()),
            GateDecision::Deny => {
                outcome.stop = FlushStop::GateDenied;
                0
            }
        };
        for item in self.pending.drain(..permitted) {
            let entry = item.entry(TxItemOutcome::Submitted {
                release: Release::AtSubmission,
            });
            writer.push(entry).unwrap();
            outcome.submitted += 1;
            outcome.bytes += u32::from(entry.len);
            self.wire.borrow_mut().push_back(item.bytes);
        }
        for item in self.pending.iter().take(offered - permitted) {
            let cause = if permitted == 0 {
                PendingCause::GateDenied
            } else {
                PendingCause::NotAttempted
            };
            writer
                .push(item.entry(TxItemOutcome::Pending { cause }))
                .unwrap();
        }
        outcome
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        _budget: Budget,
        _handler: &mut H,
    ) -> CompletionOutcome {
        CompletionOutcome::default()
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        let _ = self.known(queue)?;
        self.give_back(report, ReturnReason::Cancelled)
    }
}

impl TxHalf for Tx {
    fn capabilities(&self) -> &CapabilitySnapshot {
        &self.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        None
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        if destination.port() == 0 {
            return Err(RouteError::Unsupported);
        }
        if self.route.is_some() {
            return Err(RouteError::RouteLimit);
        }
        let route = RouteId::new(self.snapshot.epoch, 0, NonZeroU32::MIN);
        self.route = Some(route);
        Ok(route)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        if self.route != Some(route) {
            return Err(RouteError::Unknown);
        }
        if self.queue.is_some() {
            return Err(RouteError::InUse);
        }
        self.route = None;
        Ok(())
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        if self.route != Some(config.route) {
            return Err(QueueError::RouteUnknown);
        }
        if config.etf.is_some() {
            return Err(QueueError::EtfUnavailable {
                reason: Reason::LibraryApi,
            });
        }
        if self.queue.is_some() {
            return Err(QueueError::QueueLimit);
        }
        self.queue = Some(config);
        Ok(queue_id())
    }

    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        let _ = self.known(queue)?;
        let outcome = self.give_back(report, ReturnReason::QueueClosed)?;
        if !outcome.more {
            self.queue = None;
        }
        Ok(outcome)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.known(queue).map(|_| ())
    }
}

impl RxBackend for Rx {
    fn poll_rx<H: RxHandler>(&mut self, budget: Budget, handler: &mut H) -> RxOutcome {
        let mut outcome = RxOutcome {
            delivered: 0,
            dropped: 0,
            spent: Spent::default(),
            stop: RxStop::Budget,
        };
        // A receive happens only with room for the longest datagram, so the
        // payload never exceeds the budget.
        while outcome.spent.datagrams < budget.datagrams()
            && outcome.spent.ops < budget.ops()
            && budget.bytes() - outcome.spent.bytes >= u64::from(self.snapshot.max_datagram)
        {
            outcome.spent.ops += 1;
            let Some(bytes) = self.wire.borrow_mut().pop_front() else {
                outcome.stop = RxStop::WouldBlock;
                break;
            };
            outcome.delivered += 1;
            outcome.spent.datagrams += 1;
            outcome.spent.bytes += u64::try_from(bytes.len()).unwrap();
            let lent = RxDatagram::new(&bytes, LOCAL, PathId::new(3), self.snapshot.epoch, None);
            if handler.datagram(lent).is_break() {
                outcome.stop = RxStop::HandlerStopped;
                break;
            }
        }
        outcome
    }
}

impl RxHalf for Rx {
    fn capabilities(&self) -> &CapabilitySnapshot {
        &self.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        None
    }

    fn max_datagram(&self) -> u16 {
        self.snapshot.max_datagram
    }

    /// Never called: the half does not share.
    fn shared_recv_failed(&mut self, _errno: Errno) {}
}

struct Permit(u16);

impl SenderGate for Permit {
    fn check(&mut self, _candidate: &Exposure<'_>) -> GateDecision {
        NonZeroU16::new(self.0).map_or(GateDecision::Deny, |count| GateDecision::Permit { count })
    }
}

#[derive(Default)]
struct Seen(Vec<(Vec<u8>, SocketAddr, PathId, BackendEpoch)>);

impl RxHandler for Seen {
    fn datagram(&mut self, datagram: RxDatagram<'_>) -> ControlFlow<()> {
        self.0.push((
            datagram.bytes().to_vec(),
            datagram.source(),
            datagram.path(),
            datagram.epoch(),
        ));
        ControlFlow::Continue(())
    }

    fn dropped(&mut self, _drop: RxDrop) {}
}

/// Opens a route and a queue as an agent does, through the trait only.
fn open_queue(tx: &mut impl TxHalf, destination: SocketAddr) -> TxQueueId {
    let route = tx.add_route(destination).unwrap();
    tx.open_queue(TxQueueConfig {
        authority: Authority::FIRST,
        route,
        max_pending: NonZeroU16::new(100).unwrap(),
        etf: None,
    })
    .unwrap()
}

/// Queues one datagram of `bytes` through the trait only.
fn send(tx: &mut impl TxHalf, queue: TxQueueId, token: u64, bytes: &[u8]) -> TxTicket {
    let mut frame = tx.claim_tx(queue, bytes.len()).unwrap();
    frame.bytes_mut().copy_from_slice(bytes);
    let commit = Commit {
        len: bytes.len(),
        token: SenderToken::new(token),
        options: TxOptions::none(),
    };
    frame
        .commit(commit)
        .map_err(|refused| refused.error)
        .unwrap()
}

fn poll(rx: &mut impl RxHalf, seen: &mut Seen) -> RxOutcome {
    rx.poll_rx(Budget::new(8, 1 << 20, 8), seen)
}

fn flush(tx: &mut impl TxHalf, queue: TxQueueId, permit: u16, report: &mut TxReport) -> FlushStop {
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MAX,
        max_bytes: u32::MAX,
    };
    tx.flush(request, &mut Permit(permit), report).stop
}

#[test]
fn an_outside_backend_makes_tickets_fills_reports_and_lends_datagrams() {
    let (mut tx, mut rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    let first = send(&mut tx, queue, 7, b"first");
    let second = send(&mut tx, queue, 8, b"second");
    assert_ne!(first, second);
    assert_eq!(second.id().generation().get(), 2);

    let mut report = TxReport::new();
    assert_eq!(flush(&mut tx, queue, 1, &mut report), FlushStop::Exposed);
    // The evidence is not overwritten while it is unread.
    assert_eq!(
        flush(&mut tx, queue, 1, &mut report),
        FlushStop::ReportNotEmpty
    );
    let sent = report.pop_front().unwrap();
    assert_eq!((sent.ticket, sent.token.get(), sent.len), (first, 7, 5));
    let release = Release::AtSubmission;
    assert_eq!(sent.outcome, TxItemOutcome::Submitted { release });
    let kept = report.pop_front().unwrap();
    assert_eq!(kept.ticket, second);
    let cause = PendingCause::NotAttempted;
    assert_eq!(kept.outcome, TxItemOutcome::Pending { cause });
    assert_eq!(report.pop_front(), None);

    let mut seen = Seen::default();
    let outcome = poll(&mut rx, &mut seen);
    assert_eq!((outcome.delivered, outcome.stop), (1, RxStop::WouldBlock));
    let lent = (
        b"first".to_vec(),
        LOCAL,
        PathId::new(3),
        BackendEpoch::FIRST,
    );
    assert_eq!(seen.0, [lent]);
}

#[test]
fn a_permit_above_the_offer_is_a_gate_error_and_exposes_nothing() {
    let (mut tx, mut rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    let tickets = [1, 2].map(|token| send(&mut tx, queue, token, b"kept"));
    let mut report = TxReport::new();
    let error = FlushStop::GateError {
        permitted: 3,
        offered: 2,
    };
    assert_eq!(flush(&mut tx, queue, 3, &mut report), error);
    let cause = PendingCause::GateDenied;
    for ticket in tickets {
        let entry = report.pop_front().unwrap();
        assert_eq!(entry.ticket, ticket);
        assert_eq!(entry.outcome, TxItemOutcome::Pending { cause });
    }
    assert_eq!(report.pop_front(), None);
    let mut seen = Seen::default();
    assert_eq!(poll(&mut rx, &mut seen).delivered, 0);

    // Both are still queued, and a permit of exactly the offer sends them.
    assert_eq!(flush(&mut tx, queue, 2, &mut report), FlushStop::Exposed);
    assert_eq!(poll(&mut rx, &mut seen).delivered, 2);
}

#[test]
fn a_flush_and_a_poll_stay_within_their_byte_budgets() {
    let (mut tx, mut rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    for token in 1..=3 {
        let _ = send(&mut tx, queue, token, &[0; 100]);
    }
    let mut report = TxReport::new();
    let mut flush_within = |max_bytes, permit| {
        let request = FlushRequest {
            queue,
            max_datagrams: NonZeroU16::MAX,
            max_bytes,
        };
        let outcome = tx.flush(request, &mut Permit(permit), &mut report);
        let entries = std::iter::from_fn(|| report.pop_front()).count();
        (outcome.stop, outcome.bytes, entries)
    };
    let too_long = FlushStop::HeadExceedsBudget { head_len: 100 };
    assert_eq!(flush_within(99, 1), (too_long, 0, 0));
    // The bound is inclusive, and what is past it is not a candidate.
    assert_eq!(flush_within(200, 2), (FlushStop::Exposed, 200, 2));
    assert_eq!(flush_within(299, 1), (FlushStop::Exposed, 100, 1));
    assert_eq!(flush_within(299, 1), (FlushStop::QueueEmpty, 0, 0));

    let mut seen = Seen::default();
    let longest = u64::from(MAX_DATAGRAM);
    let mut poll_within = |bytes, ops| {
        let outcome = rx.poll_rx(Budget::new(8, bytes, ops), &mut seen);
        (outcome.stop, outcome.delivered, outcome.spent.bytes)
    };
    assert_eq!(poll_within(longest - 1, 8), (RxStop::Budget, 0, 0));
    assert_eq!(poll_within(longest, 8), (RxStop::Budget, 1, 100));
    assert_eq!(poll_within(1 << 20, 1), (RxStop::Budget, 1, 100));
    assert_eq!(poll_within(1 << 20, 8), (RxStop::WouldBlock, 1, 100));
}

#[test]
fn a_full_report_gives_the_entry_back_and_a_close_goes_on_with_the_next() {
    let (mut tx, _rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    let tickets: Vec<_> = (0..70).map(|at| send(&mut tx, queue, at, b"x")).collect();

    let mut report = TxReport::new();
    let full = tx.close_queue(queue, &mut report).unwrap();
    assert_eq!(usize::from(full.returned), TX_REPORT_CAPACITY);
    assert!(full.more);
    let mut returned = Vec::new();
    while let Some(entry) = report.pop_front() {
        returned.push(entry.ticket);
    }
    let rest = tx.close_queue(queue, &mut report).unwrap();
    assert_eq!((rest.returned, rest.more), (6, false));
    while let Some(entry) = report.pop_front() {
        returned.push(entry.ticket);
    }
    assert_eq!(returned, tickets);
    assert_eq!(tx.retry_queue(queue), Err(QueueError::UnknownQueue));
}

#[test]
fn the_defaults_refuse_the_timed_route_and_the_receive_shards() {
    let (mut tx, rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    assert_eq!(
        tx.drain_etf(queue, &mut []),
        Err(EtfDrainError::Queue(QueueError::EtfRefused))
    );
    assert_eq!(tx.tai_now_ns(), None);
    assert_eq!(rx.share_recv().err(), Some(Errno::NOSYS));
    assert_eq!(TxHalf::capabilities(&tx), RxHalf::capabilities(&rx));
    assert_eq!(rx.max_datagram(), MAX_DATAGRAM);

    let etf = EtfQueue {
        interface: 1,
        priority: 1,
        delta_ns: 1,
    };
    let route = tx.route.unwrap();
    let timed = tx.open_queue(TxQueueConfig {
        authority: Authority::FIRST,
        route,
        max_pending: NonZeroU16::MIN,
        etf: Some(etf),
    });
    assert!(matches!(timed, Err(QueueError::EtfUnavailable { .. })));
}

#[test]
fn the_sockets_halves_work_through_the_same_traits() {
    let any = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let endpoint = SocketsBackend::open(
        &SocketsConfig::new(any),
        InstanceId::FIRST,
        Default::default(),
    )
    .unwrap();
    let local = endpoint.capabilities().local;
    let (mut tx, mut rx) = endpoint.split().unwrap();
    let queue = open_queue(&mut tx, local);
    let ticket = send(&mut tx, queue, 9, b"looped");
    let mut report = TxReport::new();
    assert_eq!(flush(&mut tx, queue, 1, &mut report), FlushStop::Exposed);
    assert_eq!(report.pop_front().unwrap().ticket, ticket);

    let mut seen = Seen::default();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while seen.0.is_empty() && std::time::Instant::now() < end {
        let _ = poll(&mut rx, &mut seen);
    }
    let (bytes, source, ..) = seen.0.first().unwrap();
    assert_eq!((bytes.as_slice(), *source), (b"looped".as_slice(), local));
    assert_eq!(TxHalf::capabilities(&tx), RxHalf::capabilities(&rx));
}

/// How long a reset of [`Port`] may wait for its device, in nanoseconds.
const RESET_BOUND: u64 = 1_000;

/// One device with one endpoint, which never opens again.
#[derive(Default)]
struct Port {
    /// The device let go of its memory.
    released: bool,
    now: u64,
    /// When the reset began.
    reset: Option<u64>,
    ended: bool,
}

/// What a half leaves behind: the items that were never sent.
type Unsent = Vec<TxEntry>;

struct TxSeat;
struct RxSeat;

/// The TX half stays with the thread and the RX half finds its buffer
/// there, as two queues of one device would.
type OnThread = RefCell<Option<Rx>>;
std::thread_local!(static RX: OnThread = const { RefCell::new(None) });

impl Seat for TxSeat {
    type Half = Tx;
    type Back = Unsent;

    fn open(self) -> Result<Tx, OpenError> {
        let (tx, rx) = halves();
        RX.set(Some(rx));
        Ok(tx)
    }

    fn close(half: Tx) -> Unsent {
        let reason = ReturnReason::Reset;
        half.pending
            .iter()
            .map(|item| item.entry(TxItemOutcome::Returned { reason }))
            .collect()
    }
}

impl Seat for RxSeat {
    type Half = Rx;
    type Back = ();

    fn open(self) -> Result<Rx, OpenError> {
        RX.take().ok_or(OpenError::Retired)
    }

    fn close(_half: Rx) {}
}

impl Backend for Port {
    type Endpoint = Option<Unsent>;
    type TxSeat = TxSeat;
    type RxSeat = RxSeat;

    fn open(
        &mut self,
        _request: &EndpointRequest,
        _instance: InstanceId,
    ) -> Result<(Option<Unsent>, Seats<Self>), OpenError> {
        let seats = Seats {
            tx: TxSeat,
            rx: RxSeat,
            capabilities: halves().0.snapshot,
        };
        Ok((None, seats))
    }

    fn join(
        &mut self,
        endpoint: &mut Option<Unsent>,
        tx: TxBack<Self>,
        (): RxBack<Self>,
    ) -> Result<(), OpenError> {
        *endpoint = Some(tx);
        Ok(())
    }

    fn reset(
        &mut self,
        endpoint: &mut Option<Unsent>,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        let unsent = endpoint.as_mut().ok_or(OpenError::HalvesNotJoined)?;
        let began = *self.reset.get_or_insert(self.now);
        let Some(mut writer) = report.writer() else {
            return Ok(Progress::More);
        };
        while let Some(entry) = unsent.first().copied() {
            if writer.push(entry).is_err() {
                return Ok(Progress::More);
            }
            let _ = unsent.remove(0);
        }
        self.ended = self.released || self.now.saturating_sub(began) >= RESET_BOUND;
        match (self.released, self.ended) {
            (true, _) => Ok(Progress::Done),
            (false, true) => Err(OpenError::BoundExpired),
            (false, false) => Ok(Progress::NotYet),
        }
    }

    fn reopen(
        &mut self,
        _endpoint: &mut Option<Unsent>,
        _request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        Err(OpenError::Retired)
    }

    fn retire(
        &mut self,
        endpoint: &mut Option<Unsent>,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.reset(endpoint, report)
    }

    fn poll(&mut self, now: u64) -> bool {
        self.now = now;
        !self.ended
    }
}

/// Opens an endpoint of any backend, serves its halves on an agent's thread,
/// which leaves one datagram unsent, and joins what comes back.
fn serve<B: Backend>(backend: &mut B) -> B::Endpoint {
    let any = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let request = EndpointRequest::new(any);
    let (mut endpoint, seats) = backend.open(&request, InstanceId::FIRST).unwrap();
    let Seats { tx, rx, .. } = seats;
    let (tx, rx) = std::thread::spawn(move || {
        let (mut tx, rx) = (tx.open().unwrap(), rx.open().unwrap());
        let queue = open_queue(&mut tx, LOCAL);
        let _ = send(&mut tx, queue, 5, b"unsent");
        (B::TxSeat::close(tx), B::RxSeat::close(rx))
    })
    .join()
    .unwrap();
    backend.join(&mut endpoint, tx, rx).unwrap();
    endpoint
}

/// One duty cycle of a reset: the tokens that came back, and how far it is.
fn reset<B: Backend>(
    backend: &mut B,
    endpoint: &mut B::Endpoint,
) -> (Vec<u64>, Result<Progress, OpenError>) {
    let (mut report, mut tokens) = (TxReport::new(), Vec::new());
    loop {
        let progress = backend.reset(endpoint, &mut report);
        while let Some(entry) = report.pop_front() {
            tokens.push(entry.token.get());
        }
        if progress != Ok(Progress::More) {
            return (tokens, progress);
        }
    }
}

#[test]
fn an_outside_backend_waits_for_its_device_and_ends_the_driver() {
    let mut port = Port::default();
    let mut endpoint = serve(&mut port);
    assert!(port.poll(10));
    // What came back before the wait is reported at once.
    let first = reset(&mut port, &mut endpoint);
    assert_eq!(first, (vec![5], Ok(Progress::NotYet)));
    port.released = true;
    assert_eq!(
        reset(&mut port, &mut endpoint),
        (vec![], Ok(Progress::Done))
    );
    let request = EndpointRequest::new(LOCAL);
    let again = port.reopen(&mut endpoint, &request);
    assert_eq!(again.err(), Some(OpenError::Retired));
    assert!(!port.poll(11), "nothing is left to serve");
}

#[test]
fn an_outside_backend_past_its_bound_fails_the_reset() {
    let mut port = Port::default();
    let mut endpoint = serve(&mut port);
    assert!(port.poll(10));
    assert_eq!(reset(&mut port, &mut endpoint).1, Ok(Progress::NotYet));
    assert!(port.poll(9 + RESET_BOUND));
    assert_eq!(reset(&mut port, &mut endpoint).1, Ok(Progress::NotYet));
    assert!(port.poll(10 + RESET_BOUND));
    let expired = Err(OpenError::BoundExpired);
    assert_eq!(reset(&mut port, &mut endpoint).1, expired);
}

#[test]
fn the_sockets_backend_serves_the_same_generic_driver_and_opens_again() {
    let mut sockets = Sockets::default();
    let mut endpoint = serve(&mut sockets);
    let done = (vec![5], Ok(Progress::Done));
    assert_eq!(reset(&mut sockets, &mut endpoint), done);
    let any = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let seats = sockets
        .reopen(&mut endpoint, &EndpointRequest::new(any))
        .unwrap();
    assert_eq!(seats.capabilities.epoch.get().get(), 2);
}

/// Permits one datagram per flush and records how each head left.
#[derive(Default)]
struct OneByOne {
    asked: u32,
    left: Vec<(TxTicket, Left)>,
}

impl SenderGate for OneByOne {
    fn check(&mut self, _candidate: &Exposure<'_>) -> GateDecision {
        self.asked += 1;
        GateDecision::Permit {
            count: NonZeroU16::MIN,
        }
    }
}

impl LaneGate for OneByOne {
    fn admits(&mut self, _lane: usize) -> bool {
        true
    }

    fn left(&mut self, _lane: usize, staged: Staged, how: Left) {
        self.left.push((staged.ticket, how));
    }
}

/// The one route of a routed sender.
struct OneRoute<'a>(&'a mut Tx);

impl Routes for OneRoute<'_> {
    type Backend = Tx;

    fn route(&mut self, route: usize) -> Option<&mut Tx> {
        (route == 0).then_some(&mut *self.0)
    }
}

const SERVE: drr::Budget = drr::Budget {
    work: 16,
    bytes: 1_000,
};

fn one_lane() -> drr::DrrConfig {
    drr::DrrConfig::new(&[100], 100).unwrap()
}

/// Queues a datagram of 5 bytes and gives the record of it.
fn stage(tx: &mut Tx, queue: TxQueueId, token: u64) -> Staged {
    Staged {
        ticket: send(tx, queue, token, b"frame"),
        charge: 64,
        len: 5,
    }
}

/// Nothing in `report` makes the driver ask for a reset: no failure of the
/// call. The caller checks that no lane waits for the control path.
fn served(report: SenderReport) -> u64 {
    assert_eq!(report.failure, None);
    report.drr.lanes[0].served_bytes
}

/// While the link is down the lane sender loses its heads as returned items
/// and asks for nothing: no failure, and no lane that waits for the control
/// path, which are what the driver resets for. The same queue sends again
/// once the link is back.
#[test]
fn a_wait_for_the_link_asks_for_no_reset_and_sending_goes_on_after_it() {
    let (mut tx, mut rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    let mut lanes = LaneSender::new(one_lane(), &[queue], 4).unwrap();
    let mut gate = OneByOne::default();
    let lost = [1, 2].map(|token| stage(&mut tx, queue, token));
    for staged in lost {
        lanes.staged(0, staged).unwrap();
    }

    tx.link_down = true;
    for _cycle in 0..3 {
        assert_eq!(served(lanes.serve(&mut tx, &mut gate, SERVE)), 0);
        assert_eq!(lanes.needs_control(0), Some(false));
        assert_eq!(tx.claim_tx(queue, 5).err(), Some(ClaimError::NotActive));
    }
    assert_eq!(gate.asked, 0, "nothing is exposed");
    let returned = lost.map(|staged| {
        (
            staged.ticket,
            Left::Returned(karyos_io::backend::ReturnReason::LinkDown),
        )
    });
    assert_eq!(gate.left, returned);
    assert_eq!(lanes.pending(0), Some(0));

    tx.link_down = false;
    let staged = stage(&mut tx, queue, 3);
    lanes.staged(0, staged).unwrap();
    assert_eq!(served(lanes.serve(&mut tx, &mut gate, SERVE)), 64);
    assert_eq!(gate.left.last(), Some(&(staged.ticket, Left::Submitted)));
    assert_eq!(poll(&mut rx, &mut Seen::default()).delivered, 1);
}

/// As above over the routes of a routed sender.
#[test]
fn a_route_that_waits_for_its_link_asks_for_no_reset_and_goes_on_after_it() {
    let (mut tx, mut rx) = halves();
    let queue = open_queue(&mut tx, LOCAL);
    let mut lanes = RoutedLaneSender::new(one_lane(), &[&[queue]], 4).unwrap();
    let mut gate = OneByOne::default();
    let lost = stage(&mut tx, queue, 1);
    let copy = |staged, position| RoutedStaged { staged, position };
    lanes.staged(0, 0, copy(lost, 1)).unwrap();

    tx.link_down = true;
    let report = lanes.serve(&mut OneRoute(&mut tx), &mut gate, SERVE);
    assert_eq!(served(report), 0);
    assert_eq!(lanes.needs_control(0, 0), Some(false));
    assert_eq!(
        gate.left,
        [(
            lost.ticket,
            Left::Returned(karyos_io::backend::ReturnReason::LinkDown)
        )]
    );

    tx.link_down = false;
    let staged = stage(&mut tx, queue, 2);
    lanes.staged(0, 0, copy(staged, 2)).unwrap();
    let report = lanes.serve(&mut OneRoute(&mut tx), &mut gate, SERVE);
    assert_eq!(served(report), 64);
    assert!(lanes.take_failures().iter().all(Option::is_none));
    assert_eq!(poll(&mut rx, &mut Seen::default()).delivered, 1);
}

/// Only a claim and a flush are refused during the wait. The flush gives
/// back its own candidates alone, with the reason.
#[test]
fn during_a_wait_for_the_link_every_other_call_goes_on() {
    let (mut tx, mut rx) = halves();
    let epoch = TxHalf::capabilities(&tx).epoch;
    let queue = open_queue(&mut tx, LOCAL);
    let mut report = TxReport::new();
    let _ = send(&mut tx, queue, 1, b"before");
    assert_eq!(flush(&mut tx, queue, 1, &mut report), FlushStop::Exposed);
    let _ = report.pop_front();
    let tickets = [2, 3].map(|token| send(&mut tx, queue, token, b"kept"));

    tx.link_down = true;
    let one = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MIN,
        max_bytes: u32::MAX,
    };
    let refused = FlushStop::Queue(QueueError::NotActive);
    assert_eq!(tx.flush(one, &mut Permit(1), &mut report).stop, refused);
    let entry = report.pop_front().unwrap();
    assert_eq!((entry.ticket, entry.token.get()), (tickets[0], 2));
    let reason = ReturnReason::LinkDown;
    assert_eq!(entry.outcome, TxItemOutcome::Returned { reason });
    assert_eq!(report.pop_front(), None, "the other item was no candidate");

    let mut seen = Seen::default();
    assert_eq!(poll(&mut rx, &mut seen).delivered, 1);
    assert_eq!(tx.retry_queue(queue), Ok(()));
    let cancelled = tx.cancel_pending(queue, &mut report).unwrap();
    assert_eq!((cancelled.returned, cancelled.more), (1, false));
    assert_eq!(report.pop_front().unwrap().ticket, tickets[1]);
    assert_eq!(tx.flush(one, &mut Permit(1), &mut report).stop, refused);
    assert_eq!(report.pop_front(), None);
    assert!(!tx.close_queue(queue, &mut report).unwrap().more);
    assert_eq!(tx.remove_route(tx.route.unwrap()), Ok(()));
    let queue = open_queue(&mut tx, LOCAL);

    // The queue opened during the wait sends after it, in the same epoch.
    tx.link_down = false;
    let _ = send(&mut tx, queue, 4, b"after");
    assert_eq!(flush(&mut tx, queue, 1, &mut report), FlushStop::Exposed);
    assert_eq!(poll(&mut rx, &mut seen).delivered, 1);
    assert_eq!(TxHalf::capabilities(&tx).epoch, epoch);
}

/// A half around another one that writes every method of its traits, those with a
/// default too: each type in a signature has a public name.
struct Through<H>(H);

impl<H: TxHalf> TxBackend for Through<H> {
    type Frame<'a>
        = H::Frame<'a>
    where
        Self: 'a;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<H::Frame<'_>, ClaimError> {
        self.0.claim_tx(queue, len)
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        self.0.flush(request, gate, report)
    }

    fn poll_completions<C: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut C,
    ) -> CompletionOutcome {
        self.0.poll_completions(budget, handler)
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.0.cancel_pending(queue, report)
    }

    fn submit_borrowed(
        &mut self,
        queue: TxQueueId,
        lease: ReadLease,
        token: SenderToken,
        options: TxOptions,
    ) -> Result<TxTicket, BorrowRejected> {
        self.0.submit_borrowed(queue, lease, token, options)
    }
}

impl<H: TxHalf> TxHalf for Through<H> {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.0.capabilities()
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.0.failure()
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        self.0.add_route(destination)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        self.0.remove_route(route)
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        self.0.open_queue(config)
    }

    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.0.close_queue(queue, report)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.0.retry_queue(queue)
    }

    /// An answer of its own: a queue without a report.
    fn drain_etf(
        &mut self,
        _queue: TxQueueId,
        _out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        Ok(0)
    }

    fn tai_now_ns(&mut self) -> Option<u64> {
        Some(7)
    }
}

impl<H: RxHalf> RxBackend for Through<H> {
    fn poll_rx<R: RxHandler>(&mut self, budget: Budget, handler: &mut R) -> RxOutcome {
        self.0.poll_rx(budget, handler)
    }
}

impl<H: RxHalf> RxHalf for Through<H> {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.0.capabilities()
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.0.failure()
    }

    fn max_datagram(&self) -> u16 {
        self.0.max_datagram()
    }

    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        Ok(Box::new(Broken))
    }

    fn shared_recv_failed(&mut self, errno: Errno) {
        self.0.shared_recv_failed(errno);
    }
}

/// A receive handle whose every receive fails.
struct Broken;

impl SharedRecv for Broken {
    fn recv_batch(
        &mut self,
        _slab: &mut [u8],
        _stride: usize,
        results: &mut [RecvResult],
    ) -> usize {
        let Some(first) = results.first_mut() else {
            return 0;
        };
        *first = RecvResult::Error(Errno::NOSYS);
        1
    }
}

#[test]
fn an_outside_half_can_write_every_method() {
    let (tx, rx) = halves();
    let (mut tx, rx) = (Through(tx), Through(rx));
    let queue = open_queue(&mut tx, LOCAL);
    let _ = send(&mut tx, queue, 1, b"through");
    let mut report = TxReport::new();
    assert_eq!(flush(&mut tx, queue, 1, &mut report), FlushStop::Exposed);
    assert_eq!(tx.drain_etf(queue, &mut []), Ok(0));
    assert_eq!(tx.tai_now_ns(), Some(7));
    let mut results = [RecvResult::Error(Errno::ADDRINUSE)];
    let received = rx
        .share_recv()
        .unwrap()
        .recv_batch(&mut [], 1, &mut results);
    assert_eq!((received, results[0]), (1, RecvResult::Error(Errno::NOSYS)));
}
