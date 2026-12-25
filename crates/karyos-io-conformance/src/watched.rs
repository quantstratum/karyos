// SPDX-License-Identifier: Apache-2.0

//! The backend under test with a count of what the driver asked it, which no
//! public item of the driver tells. It answers nothing itself, and the halves
//! go through as they are.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use karyos_io::backend::driver::{Backend, EndpointRequest, Progress, RxBack, Seat, Seats, TxBack};
use karyos_io::backend::{InstanceId, OpenError, TxReport};

/// What the driver asked, counted.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    polls: AtomicU64,
    halves: AtomicU64,
    resets: AtomicU64,
    reopens: AtomicU64,
    retirements: AtomicU64,
}

impl Seen {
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
}

impl<B: Backend> Watched<B> {
    pub(crate) fn new(backend: B) -> (Self, Arc<Seen>) {
        let seen = Arc::<Seen>::default();
        let watched = Self {
            backend,
            seen: Arc::clone(&seen),
        };
        (watched, seen)
    }

    fn seats(&self, seats: Seats<B>) -> Seats<Self> {
        Seats {
            tx: WatchedSeat {
                seat: seats.tx,
                seen: Arc::clone(&self.seen),
            },
            rx: WatchedSeat {
                seat: seats.rx,
                seen: Arc::clone(&self.seen),
            },
            capabilities: seats.capabilities,
        }
    }
}

#[derive(Debug)]
pub(crate) struct WatchedSeat<S> {
    seat: S,
    seen: Arc<Seen>,
}

impl<S: Seat> Seat for WatchedSeat<S> {
    type Half = S::Half;
    type Back = S::Back;

    fn open(self) -> Result<S::Half, OpenError> {
        let half = self.seat.open()?;
        count(&self.seen.halves);
        Ok(half)
    }

    fn close(half: S::Half) -> S::Back {
        S::close(half)
    }
}

/// Every method is here, also those with a default: one that is missing would
/// hide the answer of the backend under test.
impl<B: Backend> Backend for Watched<B> {
    type Endpoint = B::Endpoint;
    type TxSeat = WatchedSeat<B::TxSeat>;
    type RxSeat = WatchedSeat<B::RxSeat>;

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
        count(&self.seen.resets);
        self.backend.reset(endpoint, report)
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
        self.backend.retire(endpoint, report)
    }

    fn poll(&mut self, now: u64) -> bool {
        count(&self.seen.polls);
        self.backend.poll(now)
    }

    fn detach_bound(&self) -> Option<Duration> {
        self.backend.detach_bound()
    }

    fn isolates_paths(&self) -> bool {
        self.backend.isolates_paths()
    }
}
