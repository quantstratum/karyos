// SPDX-License-Identifier: Apache-2.0

//! A box forwards every call to its half, those with a default too: a
//! default that answered for the half would hide what the half can do.

use std::cell::RefCell;
use std::num::{NonZeroU16, NonZeroU32};
use std::sync::Arc;

use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{
    AppendOptions, DEFAULT_CLAIM_DEADLINE, DEFAULT_CORRUPT_RETRIES, LeaseOutcome, LogBuffer,
    LogBufferConfig, PublicationMode, ReadOrigin, Role, SenderRead,
};
use karyos_sys::sizing::{MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

use super::*;
use crate::backend::{
    Authority, BackendEpoch, BorrowError, FlushStop, GateDecision, InstanceId, RxDatagram, RxDrop,
    RxStop, Spent, TxEvent,
};
use crate::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsFrame};
use crate::sockets::scripted::ScriptedSocket;

const FAILURE: BackendFailure = BackendFailure::Os {
    operation: "test",
    errno: 7,
};

/// Notes each call and answers with a value that no default gives.
struct Half {
    snapshot: CapabilitySnapshot,
    calls: RefCell<Vec<&'static str>>,
}

impl Half {
    fn note(&self, call: &'static str) {
        self.calls.borrow_mut().push(call);
    }
}

impl TxBackend for Half {
    type Frame<'a> = SocketsFrame<'a>;

    fn claim_tx(&mut self, _: TxQueueId, _: usize) -> Result<SocketsFrame<'_>, ClaimError> {
        self.note("claim_tx");
        Err(ClaimError::NotActive)
    }

    fn flush<G: SenderGate>(
        &mut self,
        _: FlushRequest,
        _: &mut G,
        _: &mut TxReport,
    ) -> FlushOutcome {
        self.note("flush");
        FlushOutcome {
            submitted: 3,
            bytes: 4,
            spent: Spent::default(),
            stop: FlushStop::Exposed,
        }
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        _: Budget,
        _: &mut H,
    ) -> CompletionOutcome {
        self.note("poll_completions");
        CompletionOutcome {
            events: 5,
            spent: Spent::default(),
        }
    }

    fn cancel_pending(
        &mut self,
        _: TxQueueId,
        _: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.note("cancel_pending");
        Err(QueueError::UnknownQueue)
    }

    fn submit_borrowed(
        &mut self,
        _: TxQueueId,
        lease: ReadLease,
        _: SenderToken,
        _: TxOptions,
    ) -> Result<TxTicket, BorrowRejected> {
        self.note("submit_borrowed");
        let error = BorrowError::LedgerFull;
        Err(BorrowRejected { lease, error })
    }
}

impl TxHalf for Half {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.note("capabilities");
        &self.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.note("failure");
        Some(FAILURE)
    }

    fn add_route(&mut self, _: SocketAddr) -> Result<RouteId, RouteError> {
        self.note("add_route");
        Err(RouteError::RouteLimit)
    }

    fn remove_route(&mut self, _: RouteId) -> Result<(), RouteError> {
        self.note("remove_route");
        Err(RouteError::InUse)
    }

    fn open_queue(&mut self, _: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        self.note("open_queue");
        Err(QueueError::QueueLimit)
    }

    fn close_queue(&mut self, _: TxQueueId, _: &mut TxReport) -> Result<CancelOutcome, QueueError> {
        self.note("close_queue");
        Err(QueueError::NotActive)
    }

    fn retry_queue(&mut self, _: TxQueueId) -> Result<(), QueueError> {
        self.note("retry_queue");
        Err(QueueError::NeedsReset)
    }

    fn drain_etf(&mut self, _: TxQueueId, _: &mut [ErrEntry]) -> Result<usize, EtfDrainError> {
        self.note("drain_etf");
        Ok(6)
    }

    fn tai_now_ns(&mut self) -> Option<u64> {
        self.note("tai_now_ns");
        Some(8)
    }
}

impl RxBackend for Half {
    fn poll_rx<H: RxHandler>(&mut self, _: Budget, _: &mut H) -> RxOutcome {
        self.note("poll_rx");
        RxOutcome {
            delivered: 9,
            dropped: 0,
            spent: Spent::default(),
            stop: RxStop::WouldBlock,
        }
    }
}

impl RxHalf for Half {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.note("capabilities");
        &self.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.note("failure");
        Some(FAILURE)
    }

    fn max_datagram(&self) -> u16 {
        self.note("max_datagram");
        10
    }

    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        self.note("share_recv");
        Err(Errno::INTR)
    }

    fn shared_recv_failed(&mut self, _: Errno) {
        self.note("shared_recv_failed");
    }
}

struct Nothing;

impl SenderGate for Nothing {
    fn check(&mut self, _: &crate::backend::Exposure<'_>) -> GateDecision {
        GateDecision::Deny
    }
}

impl CompletionHandler for Nothing {
    fn event(&mut self, _: TxEvent) {}
}

impl RxHandler for Nothing {
    fn datagram(&mut self, _: RxDatagram<'_>) -> std::ops::ControlFlow<()> {
        std::ops::ControlFlow::Continue(())
    }

    fn dropped(&mut self, _: RxDrop) {}
}

fn half() -> Box<Half> {
    let config = SocketsConfig::new("127.0.0.1:7000".parse().unwrap());
    let endpoint =
        SocketsEndpoint::open(&config, InstanceId::FIRST, ScriptedSocket::new()).unwrap();
    Box::new(Half {
        snapshot: *endpoint.capabilities(),
        calls: RefCell::default(),
    })
}

/// A lease of one published message.
fn lease() -> ReadLease {
    let buffer = Arc::new(
        LogBuffer::new(LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 3,
            max_subscribers: 2,
            mtu: 256,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(0),
            lane: Lane::ZERO,
            session_id: 1,
            stream_id: 2,
            publication: PublicationMode::Exclusive,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            schedule_capacity: 0,
        })
        .unwrap(),
    );
    buffer.install_leases(1).unwrap();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = conductor.subscribe_as(Role::Required, true, 1).unwrap();
    let mut reader = SenderRead::new(subscription, DEFAULT_CORRUPT_RETRIES).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    let _ = publication
        .append(b"lent", AppendOptions::default())
        .unwrap();
    match reader.lease_committed(reader.position(), ReadOrigin::Cursor, 256) {
        Ok(LeaseOutcome::Leased(lease)) => lease,
        other => panic!("not leased: {other:?}"),
    }
}

/// Every call of a TX half, through the traits alone.
fn use_tx<X: TxHalf>(tx: &mut X) {
    let one = NonZeroU32::MIN;
    let queue = TxQueueId::new(BackendEpoch::FIRST, 0, one);
    let route = RouteId::new(BackendEpoch::FIRST, 0, one);
    let mut report = TxReport::new();
    assert_eq!(tx.capabilities().instance, InstanceId::FIRST);
    assert_eq!(tx.failure(), Some(FAILURE));
    let to = "127.0.0.1:7001".parse().unwrap();
    assert_eq!(tx.add_route(to), Err(RouteError::RouteLimit));
    assert_eq!(tx.remove_route(route), Err(RouteError::InUse));
    let config = TxQueueConfig {
        authority: Authority::FIRST,
        route,
        max_pending: NonZeroU16::MIN,
        etf: None,
    };
    assert_eq!(tx.open_queue(config), Err(QueueError::QueueLimit));
    let closed = tx.close_queue(queue, &mut report);
    assert_eq!(closed, Err(QueueError::NotActive));
    assert_eq!(tx.retry_queue(queue), Err(QueueError::NeedsReset));
    assert_eq!(tx.drain_etf(queue, &mut []), Ok(6));
    assert_eq!(tx.tai_now_ns(), Some(8));
    assert_eq!(tx.claim_tx(queue, 1).err(), Some(ClaimError::NotActive));
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MIN,
        max_bytes: 1,
    };
    let flushed = tx.flush(request, &mut Nothing, &mut report);
    assert_eq!((flushed.submitted, flushed.bytes), (3, 4));
    let polled = tx.poll_completions(Budget::new(1, 1, 1), &mut Nothing);
    assert_eq!(polled.events, 5);
    let cancelled = tx.cancel_pending(queue, &mut report);
    assert_eq!(cancelled, Err(QueueError::UnknownQueue));
    let refused = tx
        .submit_borrowed(queue, lease(), SenderToken::new(1), TxOptions::none())
        .unwrap_err();
    assert_eq!(refused.error, BorrowError::LedgerFull);
}

/// Every call of an RX half, through the traits alone.
fn use_rx<X: RxHalf>(rx: &mut X) {
    assert_eq!(rx.capabilities().instance, InstanceId::FIRST);
    assert_eq!(rx.failure(), Some(FAILURE));
    assert_eq!(rx.max_datagram(), 10);
    assert_eq!(rx.share_recv().err(), Some(Errno::INTR));
    rx.shared_recv_failed(Errno::INTR);
    let polled = rx.poll_rx(Budget::new(1, 1, 1), &mut Nothing);
    assert_eq!(polled.delivered, 9);
}

#[test]
fn a_boxed_tx_half_gets_every_call() {
    let mut tx = half();
    use_tx(&mut tx);
    assert_eq!(
        *tx.calls.borrow(),
        [
            "capabilities",
            "failure",
            "add_route",
            "remove_route",
            "open_queue",
            "close_queue",
            "retry_queue",
            "drain_etf",
            "tai_now_ns",
            "claim_tx",
            "flush",
            "poll_completions",
            "cancel_pending",
            "submit_borrowed",
        ]
    );
}

#[test]
fn a_boxed_rx_half_gets_every_call() {
    let mut rx = half();
    use_rx(&mut rx);
    assert_eq!(
        *rx.calls.borrow(),
        [
            "capabilities",
            "failure",
            "max_datagram",
            "share_recv",
            "shared_recv_failed",
            "poll_rx",
        ]
    );
}
