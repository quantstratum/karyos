// SPDX-License-Identifier: Apache-2.0

//! Unstable until R-CORE-26. A boxed half is a half: a backend whose halves
//! are large boxes them when it opens the endpoint, on the conductor's
//! thread, and the agent then moves a pointer and allocates nothing.
//!
//! Every call goes to the half in the box, those with a default too. The lint
//! on each impl refuses a method that is not passed on.

#[cfg(test)]
mod tests;

use std::net::SocketAddr;

use super::{CapabilitySnapshot, RxHalf, TxHalf};
use crate::backend::{
    BackendFailure, BorrowRejected, Budget, CancelOutcome, ClaimError, CompletionHandler,
    CompletionOutcome, FlushOutcome, FlushRequest, QueueError, ReadLease, RouteError, RouteId,
    RxBackend, RxHandler, RxOutcome, SenderGate, SenderToken, TxBackend, TxOptions, TxQueueConfig,
    TxQueueId, TxReport, TxTicket,
};
use crate::sockets::endpoint::EtfDrainError;
use crate::sockets::errqueue::ErrEntry;
use crate::sockets::ops::{Errno, SharedRecv};

#[deny(clippy::missing_trait_methods)]
impl<X: TxBackend> TxBackend for Box<X> {
    type Frame<'a>
        = X::Frame<'a>
    where
        Self: 'a;

    #[inline]
    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<X::Frame<'_>, ClaimError> {
        (**self).claim_tx(queue, len)
    }

    #[inline]
    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        (**self).flush(request, gate, report)
    }

    #[inline]
    fn poll_completions<H: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut H,
    ) -> CompletionOutcome {
        (**self).poll_completions(budget, handler)
    }

    #[inline]
    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        (**self).cancel_pending(queue, report)
    }

    #[inline]
    fn submit_borrowed(
        &mut self,
        queue: TxQueueId,
        lease: ReadLease,
        token: SenderToken,
        options: TxOptions,
    ) -> Result<TxTicket, BorrowRejected> {
        (**self).submit_borrowed(queue, lease, token, options)
    }
}

#[deny(clippy::missing_trait_methods)]
impl<X: TxHalf> TxHalf for Box<X> {
    #[inline]
    fn capabilities(&self) -> &CapabilitySnapshot {
        (**self).capabilities()
    }

    #[inline]
    fn failure(&self) -> Option<BackendFailure> {
        (**self).failure()
    }

    #[inline]
    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        (**self).add_route(destination)
    }

    #[inline]
    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        (**self).remove_route(route)
    }

    #[inline]
    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        (**self).open_queue(config)
    }

    #[inline]
    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        (**self).close_queue(queue, report)
    }

    #[inline]
    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        (**self).retry_queue(queue)
    }

    #[inline]
    fn drain_etf(
        &mut self,
        queue: TxQueueId,
        out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        (**self).drain_etf(queue, out)
    }

    #[inline]
    fn tai_now_ns(&mut self) -> Option<u64> {
        (**self).tai_now_ns()
    }
}

#[deny(clippy::missing_trait_methods)]
impl<X: RxBackend> RxBackend for Box<X> {
    #[inline]
    fn poll_rx<H: RxHandler>(&mut self, budget: Budget, handler: &mut H) -> RxOutcome {
        (**self).poll_rx(budget, handler)
    }
}

#[deny(clippy::missing_trait_methods)]
impl<X: RxHalf> RxHalf for Box<X> {
    #[inline]
    fn capabilities(&self) -> &CapabilitySnapshot {
        (**self).capabilities()
    }

    #[inline]
    fn failure(&self) -> Option<BackendFailure> {
        (**self).failure()
    }

    #[inline]
    fn max_datagram(&self) -> u16 {
        (**self).max_datagram()
    }

    #[inline]
    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        (**self).share_recv()
    }

    #[inline]
    fn shared_recv_failed(&mut self, errno: Errno) {
        (**self).shared_recv_failed(errno);
    }
}
