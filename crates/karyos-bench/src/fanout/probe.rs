// SPDX-License-Identifier: Apache-2.0

//! A backend around another one that notes when each first send was handed over,
//! and changes nothing else.
//!
//! The sender numbers its first sends from 1 and gives every other datagram the
//! token 0, so a copy is told from a repair, a heartbeat or a control frame by its
//! token. The end of a term is a first send too, of a header alone: its length
//! tells it. Only a repair of a whole message shows here, not that of a record of a
//! header alone, which looks like a heartbeat: the counters of the drivers tell
//! those (`Arrivals::repaired` in `receivers.rs`).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use karyos_io::backend::driver::{
    Backend, BackendCounter, CapabilitySnapshot, ContractVersion, EndpointRequest, OnInterface,
    Progress, RxBack, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    BackendFailure, BorrowRejected, Budget, CancelOutcome, ClaimError, CompletionHandler,
    CompletionOutcome, Exposure, FlushOutcome, FlushRequest, GateDecision, Handoff, InstanceId,
    OpenError, QueueError, RouteError, RouteId, SenderGate, SenderToken, TxBackend, TxOptions,
    TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::EtfDrainError;
use karyos_io::sockets::errqueue::ErrEntry;
use karyos_sys::log_buffer::ReadLease;

use super::{locked, nanos, room};
use crate::workloads::BenchError;

/// What the backend took.
#[derive(Debug, Clone)]
pub(super) struct Log {
    destinations: Vec<SocketAddr>,
    /// The length from which a datagram carries a message.
    message: usize,
    routes: Vec<(RouteId, usize)>,
    /// The destination of each queue, at the index of the queue.
    queues: Vec<Option<(TxQueueId, usize)>>,
    /// When the flush that took it ended, for each copy to each destination.
    taken: Vec<Vec<u64>>,
    copies: u64,
    /// Nanoseconds inside the flushes that took a copy.
    inside: u64,
    repairs: u64,
    unplaced: u64,
}

impl Log {
    /// For up to `copies` copies to each destination.
    pub(super) fn new(
        destinations: &[SocketAddr],
        message: usize,
        copies: usize,
    ) -> Result<Self, BenchError> {
        Ok(Self {
            destinations: destinations.to_vec(),
            message,
            routes: Vec::new(),
            queues: Vec::new(),
            taken: destinations
                .iter()
                .map(|_| room(copies))
                .collect::<Result<_, _>>()?,
            copies: 0,
            inside: 0,
            repairs: 0,
            unplaced: 0,
        })
    }

    /// First sends of a message.
    pub(super) const fn copies(&self) -> u64 {
        self.copies
    }

    /// The copies and the time inside their flushes.
    pub(super) const fn totals(&self) -> (u64, u64) {
        (self.copies, self.inside)
    }

    /// Why a run of `total` messages does not count.
    pub(super) fn faults(&self, total: usize) -> Vec<String> {
        let mut faults = Vec::new();
        for (at, taken) in self.taken.iter().enumerate() {
            if taken.len() != total {
                faults.push(format!(
                    "destination {at} was sent {} of {total} messages",
                    taken.len()
                ));
            }
        }
        if self.repairs > 0 {
            faults.push(format!("{} repairs", self.repairs));
        }
        if self.unplaced > 0 {
            faults.push(format!("{} copies on an unknown queue", self.unplaced));
        }
        faults
    }

    /// For the messages `from..to`: how long after its first copy each had its
    /// last one, and when the first and the last of all copies were taken.
    pub(super) fn spread(&self, from: usize, to: usize) -> (Vec<u64>, u64, u64) {
        let mut spread = Vec::with_capacity(to.saturating_sub(from));
        let (mut begin, mut end) = (u64::MAX, 0);
        for index in from..to {
            let (mut first, mut last) = (u64::MAX, 0);
            for taken in &self.taken {
                if let Some(at) = taken.get(index) {
                    first = first.min(*at);
                    last = last.max(*at);
                }
            }
            if first <= last {
                spread.push(last.saturating_sub(first));
                begin = begin.min(first);
                end = end.max(last);
            }
        }
        (spread, begin, end)
    }

    fn place(&self, queue: TxQueueId) -> Option<usize> {
        self.queues
            .get(usize::from(queue.index()))
            .copied()
            .flatten()
            .filter(|(open, _)| *open == queue)
            .map(|(_, at)| at)
    }

    fn opened(&mut self, queue: TxQueueId, route: RouteId) {
        let at = self
            .routes
            .iter()
            .find(|(known, _)| *known == route)
            .map(|(_, at)| *at);
        let index = usize::from(queue.index());
        if self.queues.len() <= index {
            self.queues.resize(index.saturating_add(1), None);
        }
        if let Some(slot) = self.queues.get_mut(index) {
            *slot = at.map(|at| (queue, at));
        }
    }

    fn took(&mut self, queue: TxQueueId, seen: Seen, submitted: u16, (from, to): (u64, u64)) {
        let (copies, repairs) = seen.of_first(submitted);
        self.repairs = self.repairs.saturating_add(u64::from(repairs));
        if copies == 0 {
            return;
        }
        self.copies = self.copies.saturating_add(u64::from(copies));
        self.inside = self.inside.saturating_add(to.saturating_sub(from));
        match self.place(queue).and_then(|at| self.taken.get_mut(at)) {
            Some(taken) => taken.extend((0..copies).map(|_| to)),
            None => self.unplaced = self.unplaced.saturating_add(u64::from(copies)),
        }
    }
}

/// What a flush offered, a bit for each datagram from the head.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Seen {
    copies: u64,
    repairs: u64,
}

impl Seen {
    fn of(tokens: &[SenderToken], lengths: &[u16], message: usize) -> Self {
        let mut seen = Self::default();
        let mut bit = 1u64;
        for (token, len) in tokens.iter().zip(lengths) {
            if usize::from(*len) >= message {
                if *token == SenderToken::new(0) {
                    seen.repairs |= bit;
                } else {
                    seen.copies |= bit;
                }
            }
            bit = bit.wrapping_shl(1);
        }
        seen
    }

    /// Copies and repairs among the first `count`, which are what was taken.
    fn of_first(self, count: u16) -> (u32, u32) {
        let mask = 1u64
            .checked_shl(u32::from(count))
            .map_or(u64::MAX, |bit| bit.wrapping_sub(1));
        (
            (self.copies & mask).count_ones(),
            (self.repairs & mask).count_ones(),
        )
    }
}

/// The gate of the driver, asked as before.
struct Watched<'a, G> {
    gate: &'a mut G,
    message: usize,
    seen: Seen,
}

#[deny(clippy::missing_trait_methods)]
impl<G: SenderGate> SenderGate for Watched<'_, G> {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        self.seen = Seen::of(candidate.tokens, candidate.lengths, self.message);
        self.gate.check(candidate)
    }

    fn handed_over(&mut self, handoff: Handoff) {
        self.gate.handed_over(handoff);
    }
}

/// The backend.
#[derive(Debug)]
pub(super) struct Probe<B> {
    backend: B,
    log: Arc<Mutex<Log>>,
    /// Flushes asked for, in vain too: the sign of a cycle that worked. A claim is
    /// none: a publication without a list claims a frame before it looks for data, so
    /// it does in every idle cycle.
    asked: Arc<AtomicU64>,
    epoch: Instant,
}

impl<B: Backend> Probe<B> {
    pub(super) const fn new(
        backend: B,
        log: Arc<Mutex<Log>>,
        asked: Arc<AtomicU64>,
        epoch: Instant,
    ) -> Self {
        Self {
            backend,
            log,
            asked,
            epoch,
        }
    }

    fn seats(&self, seats: Seats<B>) -> Seats<Self> {
        Seats {
            tx: TxSeat {
                seat: seats.tx,
                log: Arc::clone(&self.log),
                asked: Arc::clone(&self.asked),
                epoch: self.epoch,
            },
            rx: seats.rx,
            capabilities: seats.capabilities,
        }
    }
}

#[derive(Debug)]
pub(super) struct TxSeat<S> {
    seat: S,
    log: Arc<Mutex<Log>>,
    asked: Arc<AtomicU64>,
    epoch: Instant,
}

impl<S: Seat<Half: TxHalf>> Seat for TxSeat<S> {
    type Half = Tx<S::Half>;
    type Back = S::Back;

    fn open(self) -> Result<Tx<S::Half>, OpenError> {
        let message = locked(&self.log).message;
        Ok(Tx {
            half: self.seat.open()?,
            log: self.log,
            asked: self.asked,
            epoch: self.epoch,
            message,
        })
    }

    fn close(half: Tx<S::Half>) -> S::Back {
        S::close(half.half)
    }
}

#[derive(Debug)]
pub(super) struct Tx<H> {
    half: H,
    log: Arc<Mutex<Log>>,
    asked: Arc<AtomicU64>,
    epoch: Instant,
    message: usize,
}

impl<H> Tx<H> {
    #[inline]
    fn ask(&self) {
        let _ = self.asked.fetch_add(1, Ordering::Relaxed);
    }
}

#[deny(clippy::missing_trait_methods)]
impl<H: TxHalf> TxBackend for Tx<H> {
    type Frame<'a>
        = H::Frame<'a>
    where
        Self: 'a;

    #[inline]
    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<H::Frame<'_>, ClaimError> {
        self.half.claim_tx(queue, len)
    }

    #[inline]
    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        self.ask();
        let mut watched = Watched {
            gate,
            message: self.message,
            seen: Seen::default(),
        };
        let from = nanos(self.epoch);
        let outcome = self.half.flush(request, &mut watched, report);
        let to = nanos(self.epoch);
        let seen = watched.seen;
        if outcome.submitted > 0 && seen != Seen::default() {
            locked(&self.log).took(request.queue, seen, outcome.submitted, (from, to));
        }
        outcome
    }

    #[inline]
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
impl<H: TxHalf> TxHalf for Tx<H> {
    #[inline]
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.half.capabilities()
    }

    #[inline]
    fn failure(&self) -> Option<BackendFailure> {
        self.half.failure()
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        let route = self.half.add_route(destination)?;
        let mut log = locked(&self.log);
        if let Some(at) = log.destinations.iter().position(|one| *one == destination) {
            log.routes.push((route, at));
        }
        Ok(route)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        self.half.remove_route(route)
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        let queue = self.half.open_queue(config)?;
        locked(&self.log).opened(queue, config.route);
        Ok(queue)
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
/// hide the answer of the backend inside.
#[deny(clippy::missing_trait_methods)]
impl<B: Backend> Backend for Probe<B> {
    const CONTRACT: ContractVersion = B::CONTRACT;

    type Endpoint = B::Endpoint;
    type TxSeat = TxSeat<B::TxSeat>;
    type RxSeat = B::RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(B::Endpoint, Seats<Self>), OpenError> {
        let (endpoint, seats) = self.backend.open(request, instance)?;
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
        self.backend.reset(endpoint, report)
    }

    fn reopen(
        &mut self,
        endpoint: &mut B::Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        let seats = self.backend.reopen(endpoint, request)?;
        Ok(self.seats(seats))
    }

    fn retire(
        &mut self,
        endpoint: &mut B::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.backend.retire(endpoint, report)
    }

    fn poll(&mut self, now: u64) -> bool {
        self.backend.poll(now)
    }

    fn detach_bound(&self) -> Option<Duration> {
        self.backend.detach_bound()
    }

    fn isolates_paths(&self) -> bool {
        self.backend.isolates_paths()
    }

    fn owns_address(&self, address: IpAddr) -> bool {
        self.backend.owns_address(address)
    }

    fn interface_index(&self, address: IpAddr) -> Option<u32> {
        self.backend.interface_index(address)
    }

    fn on_interface(&self, interface: u32, address: IpAddr) -> Option<OnInterface> {
        self.backend.on_interface(interface, address)
    }

    fn has_address(&self, interface: u32) -> Option<bool> {
        self.backend.has_address(interface)
    }

    fn route_interface(&self, target: IpAddr) -> Option<u32> {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    const DATA: u16 = 1056;

    fn log(destinations: usize) -> Log {
        let addresses: Vec<SocketAddr> = (0..destinations)
            .map(|_| SocketAddr::from(([127, 0, 0, 1], 9)))
            .collect();
        Log::new(&addresses, usize::from(DATA), 4).unwrap()
    }

    /// Only what the backend took counts, and only messages: not a heartbeat, not
    /// the end of a term, and a repair apart.
    #[test]
    fn a_flush_is_told_apart_by_token_and_length() {
        let tokens = [7, 0, 8, 0, 9].map(SenderToken::new);
        let seen = Seen::of(&tokens, &[DATA, 32, 32, DATA, DATA], usize::from(DATA));
        assert_eq!(seen.of_first(0), (0, 0));
        assert_eq!(seen.of_first(3), (1, 0));
        assert_eq!(seen.of_first(5), (2, 1));
        assert_eq!(seen.of_first(64), (2, 1));
    }

    #[test]
    fn the_spread_is_of_the_messages_asked_for() {
        let mut log = log(2);
        log.taken = vec![vec![1, 10, 30], vec![9, 14, 31]];
        assert_eq!(log.spread(1, 3), (vec![4, 1], 10, 31));
        assert_eq!(log.faults(3), Vec::<String>::new());
    }

    #[test]
    fn a_missing_copy_and_a_repair_are_faults() {
        let mut log = log(2);
        log.taken = vec![vec![1, 2], vec![1]];
        log.repairs = 3;
        assert_eq!(
            log.faults(2),
            ["destination 1 was sent 1 of 2 messages", "3 repairs"]
        );
    }
}
