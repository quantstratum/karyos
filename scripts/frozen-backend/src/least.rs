// SPDX-License-Identifier: Apache-2.0

//! A backend that writes only what has no default. It opens nothing: it is here to be
//! built, and no test runs it.
//!
//! [`port`](crate::port) writes every method, so it would not see that one has lost its
//! default. A method that has a default is never added here.

use std::convert::Infallible;

use karyos_io::backend::driver::{
    Backend, CapabilitySnapshot, ContractVersion, EndpointRequest, Progress, RxBack, RxHalf, Seat,
    Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    BackendFailure, Budget, CancelOutcome, ClaimError, Commit, CommitRejected, CompletionHandler,
    CompletionOutcome, FlushOutcome, FlushRequest, InstanceId, OpenError, QueueError, RouteError,
    RouteId, RxBackend, RxHandler, RxOutcome, SenderGate, TxBackend, TxFrame, TxQueueConfig,
    TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::ops::Errno;

/// The backend.
#[derive(Debug, Clone, Copy)]
pub struct Least;

/// An endpoint, a seat, a half or a frame: there is never one.
#[derive(Debug)]
pub struct Never(Infallible);

impl Backend for Least {
    const CONTRACT: ContractVersion = ContractVersion::new(1, 0);

    type Endpoint = Never;
    type TxSeat = Never;
    type RxSeat = Never;

    fn open(
        &mut self,
        _request: &EndpointRequest,
        _instance: InstanceId,
    ) -> Result<(Never, Seats<Self>), OpenError> {
        Err(OpenError::NoCapacity)
    }

    fn join(
        &mut self,
        endpoint: &mut Never,
        _tx: TxBack<Self>,
        _rx: RxBack<Self>,
    ) -> Result<(), OpenError> {
        match endpoint.0 {}
    }

    fn reset(
        &mut self,
        endpoint: &mut Never,
        _report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        match endpoint.0 {}
    }

    fn reopen(
        &mut self,
        endpoint: &mut Never,
        _request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        match endpoint.0 {}
    }

    fn retire(
        &mut self,
        endpoint: &mut Never,
        _report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        match endpoint.0 {}
    }
}

impl Seat for Never {
    type Half = Self;
    type Back = Self;

    fn open(self) -> Result<Self, OpenError> {
        match self.0 {}
    }

    fn close(half: Self) -> Self {
        half
    }
}

impl TxFrame for Never {
    fn capacity(&self) -> usize {
        match self.0 {}
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match self.0 {}
    }

    fn commit(self, _commit: Commit) -> Result<TxTicket, CommitRejected<Self>> {
        match self.0 {}
    }
}

impl TxBackend for Never {
    type Frame<'a> = Self;

    fn claim_tx(&mut self, _queue: TxQueueId, _len: usize) -> Result<Self, ClaimError> {
        match self.0 {}
    }

    fn flush<G: SenderGate>(
        &mut self,
        _request: FlushRequest,
        _gate: &mut G,
        _report: &mut TxReport,
    ) -> FlushOutcome {
        match self.0 {}
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        _budget: Budget,
        _handler: &mut H,
    ) -> CompletionOutcome {
        match self.0 {}
    }

    fn cancel_pending(
        &mut self,
        _queue: TxQueueId,
        _report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        match self.0 {}
    }
}

impl TxHalf for Never {
    fn capabilities(&self) -> &CapabilitySnapshot {
        match self.0 {}
    }

    fn failure(&self) -> Option<BackendFailure> {
        match self.0 {}
    }

    fn add_route(&mut self, _destination: std::net::SocketAddr) -> Result<RouteId, RouteError> {
        match self.0 {}
    }

    fn remove_route(&mut self, _route: RouteId) -> Result<(), RouteError> {
        match self.0 {}
    }

    fn open_queue(&mut self, _config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        match self.0 {}
    }

    fn close_queue(
        &mut self,
        _queue: TxQueueId,
        _report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        match self.0 {}
    }

    fn retry_queue(&mut self, _queue: TxQueueId) -> Result<(), QueueError> {
        match self.0 {}
    }
}

impl RxBackend for Never {
    fn poll_rx<H: RxHandler>(&mut self, _budget: Budget, _handler: &mut H) -> RxOutcome {
        match self.0 {}
    }
}

impl RxHalf for Never {
    fn capabilities(&self) -> &CapabilitySnapshot {
        match self.0 {}
    }

    fn failure(&self) -> Option<BackendFailure> {
        match self.0 {}
    }

    fn max_datagram(&self) -> u16 {
        match self.0 {}
    }

    fn shared_recv_failed(&mut self, _errno: Errno) {
        match self.0 {}
    }
}
