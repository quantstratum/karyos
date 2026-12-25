// SPDX-License-Identifier: Apache-2.0

//! Unstable until R-CORE-26. What the driver asks of a backend beyond the
//! data calls of [`TxBackend`] and [`RxBackend`] (`quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`;
//! karyos#1566).
//!
//! The traits stand in this crate so that a backend in another crate does
//! not depend on the driver. Here are the two halves of an endpoint as the
//! agents use them, [`TxHalf`] and [`RxHalf`], and the
//! [`CapabilitySnapshot`] both carry. The driver does not use the traits
//! yet: it still names the sockets types.
//!
//! R-CORE-26 gives the backend contract a version. Until then a release may
//! change every item here, so an implementation pins the exact version of
//! this crate.

mod capabilities;

use std::net::SocketAddr;

pub use capabilities::{
    BufferSize, CapabilitySet, CapabilitySnapshot, ClockInfo, CopyMode, InterfaceSel, Membership,
    ObservationPoints, Platform, QueueAssignment,
};

use super::{
    CancelOutcome, QueueError, RouteError, RouteId, RxBackend, TxBackend, TxQueueConfig, TxQueueId,
    TxReport,
};
use crate::sockets::endpoint::EtfDrainError;
use crate::sockets::errqueue::ErrEntry;
use crate::sockets::ops::{Errno, SharedRecv};

/// Unstable until R-CORE-26. The TX half of an endpoint as the sender agent
/// uses it: the data calls of [`TxBackend`] and the routes and queues they
/// need.
///
/// Every call runs on the thread of the agent that holds the half, and none
/// waits.
pub trait TxHalf: TxBackend {
    /// The capability snapshot of the half's epoch.
    #[must_use]
    fn capabilities(&self) -> &CapabilitySnapshot;

    /// Adds a route to `destination`.
    ///
    /// # Errors
    ///
    /// Returns a [`RouteError`]; no route is added then.
    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError>;

    /// Removes `route`.
    ///
    /// # Errors
    ///
    /// Returns `NotActive`, `Unknown` for a removed or stale handle, or
    /// `InUse` while an open queue names it.
    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError>;

    /// Opens a bounded FIFO queue of one authority and one route.
    ///
    /// # Errors
    ///
    /// Returns a [`QueueError`]; no queue is opened then. A backend without
    /// the timed route refuses a configuration with an
    /// [`EtfQueue`](super::EtfQueue).
    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError>;

    /// Returns the pending items of `queue` with `QueueClosed`, up to the
    /// report capacity, then closes it; call again while `more` is true.
    /// Until then the queue takes no claim, commit or flush.
    ///
    /// # Errors
    ///
    /// Returns `ReportNotEmpty` before any change, then `NotActive` or
    /// `UnknownQueue`.
    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError>;

    /// Clears a send fault; the head is attempted again at the next flush.
    ///
    /// # Errors
    ///
    /// Returns `NotActive`, `UnknownQueue`, or `NeedsReset` for a fault
    /// that only a reset clears.
    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError>;

    /// Drains up to `out.len()` reports of timed datagrams that were
    /// dropped, without blocking (ADR-0109 points 6 and 7); returns how many
    /// it wrote. The default refuses: only a backend with the timed route
    /// has them.
    ///
    /// # Errors
    ///
    /// [`EtfDrainError::Queue`] with `NotActive`, `UnknownQueue`, or
    /// `EtfRefused` for a queue that is not timed; the receive's errno
    /// otherwise.
    fn drain_etf(
        &mut self,
        queue: TxQueueId,
        out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        let _ = (queue, out);
        Err(EtfDrainError::Queue(QueueError::EtfRefused))
    }

    /// `CLOCK_TAI` now, in nanoseconds, as the flushes of a timed queue
    /// read it (ADR-0109 point 3). The default has no such clock: `None`.
    fn tai_now_ns(&mut self) -> Option<u64> {
        None
    }
}

/// Unstable until R-CORE-26. The RX half of an endpoint as the receiver
/// agent uses it.
///
/// Every call runs on the thread of the agent that holds the half, and none
/// waits.
pub trait RxHalf: RxBackend {
    /// The capability snapshot of the half's epoch.
    #[must_use]
    fn capabilities(&self) -> &CapabilitySnapshot;

    /// The datagram limit in bytes: a longer datagram is dropped as
    /// oversize.
    #[must_use]
    fn max_datagram(&self) -> u16;

    /// A receive handle of its own for a receive shard (ADR-0127 decision
    /// 1). While shards receive, the half's owner does not poll it, so each
    /// datagram is received once.
    ///
    /// A handle can outlive its half: a backend that shares keeps what the
    /// handles use until each is dropped. The default does not share, and
    /// the receiver then polls the half itself.
    ///
    /// # Errors
    ///
    /// The OS error of the duplication, or `ENOSYS` for a backend that
    /// does not share.
    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        Err(Errno::NOSYS)
    }
}
