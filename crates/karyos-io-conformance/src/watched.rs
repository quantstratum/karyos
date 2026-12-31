// SPDX-License-Identifier: Apache-2.0

//! The backend under test with a count of what the driver asked it, which no
//! public item of the driver tells. It answers nothing itself, but for a detach
//! bound that a case sets for a backend without one, and it can hold an agent in
//! a call, as a half that hangs does.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use karyos_io::backend::driver::{
    Backend, BackendCounter, CapabilitySnapshot, ContractVersion, EndpointRequest, OnInterface,
    Progress, RxBack, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    BackendFailure, BorrowRejected, Budget, CancelOutcome, ClaimError, CompletionHandler,
    CompletionOutcome, FlushOutcome, FlushRequest, FlushStop, InstanceId, OpenError, QueueError,
    RouteError, RouteId, SenderGate, SenderToken, TxBackend, TxOptions, TxQueueConfig, TxQueueId,
    TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::EtfDrainError;
use karyos_io::sockets::errqueue::ErrEntry;
use karyos_sys::log_buffer::ReadLease;

/// What the driver asked, counted.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    polls: AtomicU64,
    seats: AtomicU64,
    halves: AtomicU64,
    refused: AtomicU64,
    full: AtomicU64,
    waits: AtomicU64,
    resets: AtomicU64,
    reopens: AtomicU64,
    retirements: AtomicU64,
    held: Mutex<Held>,
    changed: Condvar,
}

/// Where [`Seen::hold`] keeps the sender agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum At {
    /// In the open of its next seat.
    Seat,
    /// In the next call on one of its open halves.
    Half,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Held {
    #[default]
    No,
    /// The next call there waits.
    Next(At),
    /// A call waits.
    Waits,
}

/// Holds the sender agent in a call until this is dropped.
#[derive(Debug)]
pub(crate) struct Hold(Arc<Seen>);

impl Hold {
    /// Whether the agent is in the call.
    pub(crate) fn holds(&self) -> bool {
        *self.0.lock() == Held::Waits
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        *self.0.lock() = Held::No;
        self.0.changed.notify_all();
    }
}

impl Seen {
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Holds the sender agent in its next call `at` that place. Its thread is
    /// then not the one of the driver, or this holds the case too.
    pub(crate) fn hold(self: &Arc<Self>, at: At) -> Hold {
        *self.lock() = Held::Next(at);
        Hold(Arc::clone(self))
    }

    /// What a held call waits in.
    fn wait(&self, at: At) {
        let mut held = self.lock();
        if *held != Held::Next(at) {
            return;
        }
        *held = Held::Waits;
        while *held == Held::Waits {
            held = self
                .changed
                .wait(held)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Counts a step that is not the last.
    fn counted(&self, progress: Result<Progress, OpenError>) -> Result<Progress, OpenError> {
        if progress == Ok(Progress::NotYet) {
            count(&self.waits);
        }
        progress
    }

    /// Seats that their agents opened, also those that gave an error.
    pub(crate) fn seats(&self) -> u64 {
        self.seats.load(Ordering::SeqCst)
    }

    /// Claims and flushes that found the TX half not active, as without a link.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::SeqCst)
    }

    /// Opens that found no capacity.
    pub(crate) fn full(&self) -> u64 {
        self.full.load(Ordering::SeqCst)
    }

    /// Resets and retirements that were not done yet.
    pub(crate) fn waits(&self) -> u64 {
        self.waits.load(Ordering::SeqCst)
    }

    /// Calls of [`Backend::poll`].
    pub(crate) fn polls(&self) -> u64 {
        self.polls.load(Ordering::SeqCst)
    }

    /// Halves that their agents opened.
    pub(crate) fn halves(&self) -> u64 {
        self.halves.load(Ordering::SeqCst)
    }

    /// Calls of [`Backend::reset`].
    pub(crate) fn resets(&self) -> u64 {
        self.resets.load(Ordering::SeqCst)
    }

    /// Calls of [`Backend::reopen`] that opened the endpoint again.
    pub(crate) fn reopens(&self) -> u64 {
        self.reopens.load(Ordering::SeqCst)
    }

    /// Calls of [`Backend::retire`].
    pub(crate) fn retirements(&self) -> u64 {
        self.retirements.load(Ordering::SeqCst)
    }
}

fn count(counter: &AtomicU64) {
    let _ = counter.fetch_add(1, Ordering::SeqCst);
}

#[derive(Debug)]
pub(crate) struct Watched<B> {
    backend: B,
    seen: Arc<Seen>,
    /// The detach bound of a backend that has none.
    bound: Option<Duration>,
}

impl<B: Backend> Watched<B> {
    pub(crate) fn new(backend: B, bound: Option<Duration>) -> (Self, Arc<Seen>) {
        let seen = Arc::<Seen>::default();
        let watched = Self {
            backend,
            seen: Arc::clone(&seen),
            bound,
        };
        (watched, seen)
    }

    fn seats(&self, seats: Seats<B>) -> Seats<Self> {
        Seats {
            tx: WatchedTxSeat {
                seat: seats.tx,
                seen: Arc::clone(&self.seen),
            },
            rx: WatchedRxSeat {
                seat: seats.rx,
                seen: Arc::clone(&self.seen),
            },
            capabilities: seats.capabilities,
        }
    }
}

fn opened<S: Seat>(seat: S, seen: &Seen) -> Result<S::Half, OpenError> {
    let half = seat.open();
    if half.is_ok() {
        count(&seen.halves);
    }
    count(&seen.seats);
    half
}

#[derive(Debug)]
pub(crate) struct WatchedRxSeat<S> {
    seat: S,
    seen: Arc<Seen>,
}

impl<S: Seat> Seat for WatchedRxSeat<S> {
    type Half = S::Half;
    type Back = S::Back;

    fn open(self) -> Result<S::Half, OpenError> {
        opened(self.seat, &self.seen)
    }

    fn close(half: S::Half) -> S::Back {
        S::close(half)
    }
}

#[derive(Debug)]
pub(crate) struct WatchedTxSeat<S> {
    seat: S,
    seen: Arc<Seen>,
}

impl<S: Seat<Half: TxHalf>> Seat for WatchedTxSeat<S> {
    type Half = WatchedTx<S::Half>;
    type Back = S::Back;

    fn open(self) -> Result<WatchedTx<S::Half>, OpenError> {
        self.seen.wait(At::Seat);
        let half = opened(self.seat, &self.seen)?;
        Ok(WatchedTx {
            half,
            seen: self.seen,
        })
    }

    fn close(half: WatchedTx<S::Half>) -> S::Back {
        S::close(half.half)
    }
}

/// An open TX half. Every method goes to the half under test, also those with a
/// default.
#[derive(Debug)]
pub(crate) struct WatchedTx<H> {
    half: H,
    seen: Arc<Seen>,
}

#[deny(clippy::missing_trait_methods)]
impl<H: TxHalf> TxBackend for WatchedTx<H> {
    type Frame<'a>
        = H::Frame<'a>
    where
        Self: 'a;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<H::Frame<'_>, ClaimError> {
        let claimed = self.half.claim_tx(queue, len);
        if matches!(claimed, Err(ClaimError::NotActive)) {
            count(&self.seen.refused);
        }
        claimed
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        let outcome = self.half.flush(request, gate, report);
        if outcome.stop == FlushStop::Queue(QueueError::NotActive) {
            count(&self.seen.refused);
        }
        outcome
    }

    fn poll_completions<C: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut C,
    ) -> CompletionOutcome {
        self.half.poll_completions(budget, handler)
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.half.cancel_pending(queue, report)
    }

    fn submit_borrowed(
        &mut self,
        queue: TxQueueId,
        lease: ReadLease,
        token: SenderToken,
        options: TxOptions,
    ) -> Result<TxTicket, BorrowRejected> {
        self.half.submit_borrowed(queue, lease, token, options)
    }
}

#[deny(clippy::missing_trait_methods)]
impl<H: TxHalf> TxHalf for WatchedTx<H> {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.half.capabilities()
    }

    /// The agent asks in every duty cycle.
    fn failure(&self) -> Option<BackendFailure> {
        self.seen.wait(At::Half);
        self.half.failure()
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        self.half.add_route(destination)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        self.half.remove_route(route)
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        self.half.open_queue(config)
    }

    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.half.close_queue(queue, report)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.half.retry_queue(queue)
    }

    fn drain_etf(
        &mut self,
        queue: TxQueueId,
        out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        self.half.drain_etf(queue, out)
    }

    fn tai_now_ns(&mut self) -> Option<u64> {
        self.half.tai_now_ns()
    }
}

/// Every method is here, also those with a default: one that is missing would
/// hide the answer of the backend under test.
#[deny(clippy::missing_trait_methods)]
impl<B: Backend> Backend for Watched<B> {
    const CONTRACT: ContractVersion = B::CONTRACT;

    type Endpoint = B::Endpoint;
    type TxSeat = WatchedTxSeat<B::TxSeat>;
    type RxSeat = WatchedRxSeat<B::RxSeat>;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(B::Endpoint, Seats<Self>), OpenError> {
        let opened = self.backend.open(request, instance);
        if matches!(opened, Err(OpenError::NoCapacity)) {
            count(&self.seen.full);
        }
        let (endpoint, seats) = opened?;
        Ok((endpoint, self.seats(seats)))
    }

    fn join(
        &mut self,
        endpoint: &mut B::Endpoint,
        tx: TxBack<Self>,
        rx: RxBack<Self>,
    ) -> Result<(), OpenError> {
        self.backend.join(endpoint, tx, rx)
    }

    fn reset(
        &mut self,
        endpoint: &mut B::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        count(&self.seen.resets);
        self.seen.counted(self.backend.reset(endpoint, report))
    }

    fn reopen(
        &mut self,
        endpoint: &mut B::Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        let seats = self.backend.reopen(endpoint, request)?;
        count(&self.seen.reopens);
        Ok(self.seats(seats))
    }

    fn retire(
        &mut self,
        endpoint: &mut B::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        count(&self.seen.retirements);
        self.seen.counted(self.backend.retire(endpoint, report))
    }

    fn poll(&mut self, now: u64) -> bool {
        count(&self.seen.polls);
        self.backend.poll(now)
    }

    fn detach_bound(&self) -> Option<Duration> {
        self.backend.detach_bound().or(self.bound)
    }

    fn isolates_paths(&self) -> bool {
        self.backend.isolates_paths()
    }

    fn owns_address(&self, address: std::net::IpAddr) -> bool {
        self.backend.owns_address(address)
    }

    fn interface_index(&self, address: std::net::IpAddr) -> Option<u32> {
        self.backend.interface_index(address)
    }

    fn on_interface(&self, interface: u32, address: std::net::IpAddr) -> Option<OnInterface> {
        self.backend.on_interface(interface, address)
    }

    fn has_address(&self, interface: u32) -> Option<bool> {
        self.backend.has_address(interface)
    }

    fn route_interface(&self, target: std::net::IpAddr) -> Option<u32> {
        self.backend.route_interface(target)
    }

    fn etf_supported(&self) -> bool {
        self.backend.etf_supported()
    }

    fn supports_managed_guards(&self) -> bool {
        self.backend.supports_managed_guards()
    }

    fn backend_counters(&self) -> Vec<BackendCounter> {
        self.backend.backend_counters()
    }

    fn read_backend_counters(&mut self, values: &mut [u64]) {
        self.backend.read_backend_counters(values);
    }
}
