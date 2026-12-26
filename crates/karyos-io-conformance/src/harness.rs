// SPDX-License-Identifier: Apache-2.0

//! What the user of the suite gives it.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::Backend;

/// Something that goes wrong, or waits, in a backend under test.
///
/// Every one acts on the backend that [`Harness::backend`] gave, which the
/// driver owns by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// The last port ends by itself: nothing is left to serve.
    PortEnds,
    /// The next open of an endpoint fails, and with it the last port.
    OpenFails,
    /// The device gives no memory back: every reset and every retirement
    /// answers [`Progress::NotYet`](karyos_io::backend::driver::Progress::NotYet)
    /// and runs into the bound of the backend, and the last port ends with it.
    /// Until then the other endpoints send and receive.
    MemoryHeld,
    /// No queue and no port is free for one more endpoint
    /// ([`OpenError::NoCapacity`](karyos_io::backend::OpenError::NoCapacity)),
    /// from now on. The open ones work on, also through a reset: an endpoint
    /// keeps its share of the backend until it ends.
    NoRoom,
    /// One half of one endpoint fails.
    HalfFails(AgentKind),
    /// The agent that holds the halves of this side fails: a call of the
    /// backend on its thread panics. Only the harness makes the panic.
    AgentFails(AgentKind),
    /// After [`MemoryHeld`](Self::MemoryHeld), and before the bound: the device
    /// gives its memory back.
    MemoryBack,
    /// The link goes down, and the backend keeps its endpoints open and waits.
    LinkDown,
    /// After [`LinkDown`](Self::LinkDown): the link is back.
    LinkUp,
    /// The TX half of an endpoint that sends nothing has work that only a call
    /// of [`TxBackend::poll_completions`](karyos_io::backend::TxBackend::poll_completions)
    /// can do. [`Harness::work_done`] says when it is done.
    WorkWaits,
}

/// What a case needs of a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Need {
    /// Datagrams arrive at the peer and come from it
    /// ([`Harness::reaches_peer`]).
    Peer,
    /// Two endpoints at one time ([`Harness::opens_two`]).
    TwoEndpoints,
    /// A fault that the harness causes.
    Fault(Fault),
    /// The driver does not do yet what the case asks of it. The number is the
    /// issue in `quantstratum/karyos`. Such a case is never run.
    Issue(u32),
}

impl fmt::Display for Need {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer => f.write_str("a peer that it reaches"),
            Self::TwoEndpoints => f.write_str("two endpoints at one time"),
            Self::Fault(fault) => write!(f, "{fault}"),
            Self::Issue(number) => write!(f, "karyos#{number}"),
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortEnds => f.write_str("the last port ends"),
            Self::OpenFails => f.write_str("an open fails"),
            Self::NoRoom => f.write_str("no queue is free for one more endpoint"),
            Self::MemoryHeld => f.write_str("the device holds its memory"),
            Self::HalfFails(agent) => write!(f, "the half of the {agent:?} agent fails"),
            Self::AgentFails(agent) => write!(f, "the {agent:?} agent fails"),
            Self::MemoryBack => f.write_str("the device gives its memory back"),
            Self::LinkDown => f.write_str("the link goes down"),
            Self::LinkUp => f.write_str("the link comes back"),
            Self::WorkWaits => f.write_str("an idle TX half has work of its own"),
        }
    }
}

/// A backend under test and what the suite cannot know of it. Each case gets
/// a new harness, on a thread of its own.
///
/// The suite takes the wire between the backend and its peer to keep the order
/// of the datagrams and to lose none once the first one has arrived: it sends a
/// last one and compares everything before it.
///
/// Nothing watches [`reaches_peer`](Self::reaches_peer),
/// [`opens_two`](Self::opens_two), [`can_cause`](Self::can_cause) and the
/// closure that makes the harness: one of them that does not come back stops the
/// suite. Every other method runs under the limit of the case.
pub trait Harness: Send + 'static {
    /// The backend under test.
    type Backend: Backend;
    /// The backend of the other side. The same one, or another when a process
    /// can have only one of the backend under test: the operating system's
    /// sockets, for example.
    type Peer: Backend;

    /// Makes the backend, ready to open an endpoint. Called once.
    ///
    /// # Errors
    ///
    /// Why it cannot; the case fails with it.
    fn backend(&mut self) -> Result<Self::Backend, String>;

    /// Makes the peer. Called at most once, after [`backend`](Self::backend),
    /// and only when [`reaches_peer`](Self::reaches_peer) allows it.
    ///
    /// # Errors
    ///
    /// Why it cannot; the case fails with it.
    fn peer(&mut self) -> Result<Self::Peer, String>;

    /// Whether datagrams go from the backend to the peer and back. The suite
    /// asks before each case that needs it.
    ///
    /// # Errors
    ///
    /// Why they do not, for the report.
    fn reaches_peer(&self) -> Result<(), String>;

    /// Whether the backend has two endpoints open at one time, at one address:
    /// the second one on a port that the suite names, just above the port that
    /// the backend chose for the first. The default says that it has.
    ///
    /// # Errors
    ///
    /// Why it has not, for the report.
    fn opens_two(&self) -> Result<(), String> {
        Ok(())
    }

    /// The local address of the endpoints of the backend.
    #[must_use]
    fn address(&self) -> IpAddr;

    /// The local address of the endpoints of the peer.
    #[must_use]
    fn peer_address(&self) -> IpAddr;

    /// The longest wait for anything in a case. It is on the real clock and
    /// above the bounds of the backend.
    #[must_use]
    fn limit(&self) -> Duration;

    /// Whether [`cause`](Self::cause) can do this. The suite asks before the
    /// case, which is not run after an error.
    ///
    /// # Errors
    ///
    /// Why it cannot, for the report.
    fn can_cause(&self, fault: Fault) -> Result<(), String>;

    /// Causes `fault` in the backend, which works in a driver meanwhile.
    ///
    /// It may return before the fault takes effect: the suite waits for what
    /// follows from it. The exceptions are [`Fault::MemoryHeld`],
    /// [`Fault::OpenFails`] and [`Fault::NoRoom`], which hold for the next call
    /// of the backend after this one.
    ///
    /// # Errors
    ///
    /// Why it did not work; the case fails with it.
    fn cause(&mut self, fault: Fault) -> Result<(), String>;

    /// Whether the backend has done the work of [`Fault::WorkWaits`]. Only a
    /// harness that can cause it needs this; the default never says so.
    #[must_use]
    fn work_done(&self) -> bool {
        false
    }
}
