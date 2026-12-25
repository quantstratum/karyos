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
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortEnds => f.write_str("the last port ends"),
            Self::OpenFails => f.write_str("an open fails"),
            Self::MemoryHeld => f.write_str("the device holds its memory"),
            Self::HalfFails(agent) => write!(f, "the half of the {agent:?} agent fails"),
            Self::AgentFails(agent) => write!(f, "the {agent:?} agent fails"),
        }
    }
}

/// A backend under test and what the suite cannot know of it. Each case gets
/// a new harness, on a thread of its own.
pub trait Harness: Send + 'static {
    /// The backend under test.
    type Backend: Backend;

    /// Makes the backend, ready to open an endpoint. Called once.
    ///
    /// # Errors
    ///
    /// Why it cannot; the case fails with it.
    fn backend(&mut self) -> Result<Self::Backend, String>;

    /// The local address of the endpoints of the backend.
    #[must_use]
    fn address(&self) -> IpAddr;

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
