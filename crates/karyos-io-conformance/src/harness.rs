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
    /// The device gives no memory back: every reset and every retirement runs
    /// into the bound of the backend, and the last port ends with it.
    MemoryHeld,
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
}

/// What a case needs of a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Need {
    /// Datagrams arrive at the peer and come from it
    /// ([`Harness::reaches_peer`]).
    Peer,
    /// A fault that the harness causes.
    Fault(Fault),
}

impl fmt::Display for Need {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer => f.write_str("a peer that it reaches"),
            Self::Fault(fault) => write!(f, "{fault}"),
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortEnds => f.write_str("the last port ends"),
            Self::OpenFails => f.write_str("an open fails"),
            Self::MemoryHeld => f.write_str("the device holds its memory"),
            Self::HalfFails(agent) => write!(f, "the half of the {agent:?} agent fails"),
            Self::AgentFails(agent) => write!(f, "the {agent:?} agent fails"),
            Self::MemoryBack => f.write_str("the device gives its memory back"),
            Self::LinkDown => f.write_str("the link goes down"),
            Self::LinkUp => f.write_str("the link comes back"),
        }
    }
}

/// A backend under test and what the suite cannot know of it. Each case gets
/// a new harness, on a thread of its own.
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
    /// # Errors
    ///
    /// Why it did not work; the case fails with it.
    fn cause(&mut self, fault: Fault) -> Result<(), String>;
}
