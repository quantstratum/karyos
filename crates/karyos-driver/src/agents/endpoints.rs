// SPDX-License-Identifier: Apache-2.0

//! The conductor's endpoint table (`quantstratum-docs:
//! karyos/design/driver-network-agents.md` §2.4 and §4.2, phase 3;
//! `sockets-backend.md` 3.10): the conductor opens each endpoint over the
//! driver's backend (ADR-0145) and sends the seat of the TX half to the
//! sender agent and that of the RX half to the receiver agent, which open
//! them. An endpoint is reset, reopened or retired only once both halves are
//! closed and joined:
//!
//! - **Open.** Both agents' command and reply slots are reserved before the
//!   endpoint is opened. [`EndpointEvent::Opened`] follows once both agents
//!   answered `Attached`.
//! - **Reset.** The conductor asks both agents for their halves, joins
//!   them, resets the endpoint (reporting each item it returns), reopens it
//!   with the next epoch and attaches the new halves;
//!   [`EndpointEvent::Reopened`] follows once both agents hold them again.
//!   The sender asks for a reset when a publication needs one
//!   ([`AgentEvent::ResetRequested`]); a request within the endpoint's
//!   interval is deferred, and the interval doubles while the fault
//!   recurs (1 s to 60 s). A half that stopped on a failure, for example
//!   an error of its socket, asks for one too ([`AgentEvent::HalfFailed`],
//!   karyos#1572), under the same interval. A port that is still taken is
//!   tried again in later polls, for at most [`REOPEN_BOUND`]
//!   (karyos#1573). A path of a channel whose interface is gone waits for it
//!   without a bound (ADR-0158).
//! - **Retire.** The same hand back and join, then `retire` until complete:
//!   the socket closes and the entry leaves the table.
//! - **More than one cycle.** A backend that answers [`Progress::NotYet`] to a
//!   reset or a retirement is asked again in the next poll. The entry stays
//!   joined and keeps its address meanwhile. The backend bounds how long it
//!   answers that ([`OpenError::BoundExpired`]); the table does not.
//! - **A half that stays out.** An agent that does not give a half back within
//!   [`Backend::detach_bound`] fails the endpoint
//!   ([`EndpointError::DetachBound`]). The bound counts the time between polls,
//!   from the first one that finds the half out. An answer that arrived is
//!   served before the bound. It also holds while the agent has no room for the
//!   call, or has not answered the seat of an endpoint that has to come back;
//!   the call then follows as soon as it can. The count starts again when the
//!   agent answers its `Attach`, makes room, or took a command from a ring
//!   that is full again: it works then. A reset that an agent asked for counts
//!   until no agent is in its way, also when it is not asked for again.
//!   A seat of an endpoint that stays has no bound. Without that bound, as over
//!   sockets, the table waits. An endpoint that was failing already keeps its
//!   first error, and [`EndpointEvent::HalfOverdue`] reports the bound.
//! - **Failure.** When an agent refuses a seat, a seat does not open, or a
//!   command to one agent
//!   cannot be posted after the other's was, the entry is failing: it is
//!   not active, the half still with an agent is asked back and dropped
//!   (closing its descriptor), and one [`EndpointEvent::Failed`] reports it
//!   once both halves are accounted for; then the entry leaves the table.
//! - **Stop.** After the runner hands the agents back (DN-8),
//!   [`Endpoints::reclaim`] collects what every closed half gave back: from
//!   the agents, in unpolled answers and in the table. It joins and retires
//!   every endpoint whose two halves gave something back and drops the rest,
//!   seats that no agent opened included, so every descriptor closes. It goes
//!   round the endpoints whose backend is not done until each one is or fails,
//!   so it takes as long as the longest bound of the backend, not their sum.
//!
//! Every step runs on the control path. The table holds at most the
//! agents' `max_endpoints` entries, allocated at creation. Reference
//! counting endpoints per stream and their lookup by local bind and family
//! (design §4.2) belong to phase 4, where streams use them.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use karyos_io::backend::driver::{
    Backend, CapabilitySnapshot, ContractCheck, EndpointRequest, InterfaceSel, OnInterface,
    Progress, RxBack, Seats, TxBack,
};
use karyos_io::backend::{BackendFailure, InstanceId, OpenError, TxEntry, TxReport};
use karyos_io::sockets::endpoint::MulticastConfig;
use karyos_sys::host_clock::age_ns;

use super::ended::EndedBefore;
use super::{
    AgentCommand, AgentConfig, AgentError, AgentEvent, AgentKind, AgentLink, AgentLinks,
    EndpointId, HalfBack, HalfSeat, NetworkAgents,
};
use crate::embedded::StreamTerms;
use paths::PathAt;

pub(crate) mod paths;

/// Why an endpoint operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EndpointError {
    /// The table holds `max_endpoints` entries.
    #[error("the endpoint table is full")]
    TableFull,
    /// No entry of that id.
    #[error("unknown endpoint {0:?}")]
    Unknown(EndpointId),
    /// The endpoint is resetting, retiring, attaching or failing.
    #[error("endpoint {0:?} is busy")]
    Busy(EndpointId),
    /// Opening or reopening the endpoint or the seat of one half failed.
    #[error("cannot open the endpoint: {0}")]
    Open(OpenError),
    /// A reset could not bind the endpoint's own address again: it stayed in
    /// use for [`REOPEN_BOUND`] (karyos#1573).
    #[error("cannot open the endpoint again: {error}, tried for {} ms", waited_ns / 1_000_000)]
    StillInUse {
        /// The error of the last try.
        error: OpenError,
        /// The time since the first try (ns).
        waited_ns: u64,
    },
    /// An agent's rings refused or failed.
    #[error(transparent)]
    Agent(AgentError),
    /// An agent refused the seat of a half: a broken invariant, since the table
    /// is sized for the agents' capacity, unless the agent still holds a half
    /// past the bound of the backend ([`EndpointError::DetachBound`]).
    #[error("the {0:?} agent refused a half")]
    Refused(AgentKind),
    /// A half that was called back gave nothing back: its agent is gone.
    #[error("a half of the endpoint gave nothing back")]
    HalfMissing,
    /// An agent did not give a half back within the bound of the backend
    /// ([`Backend::detach_bound`]). The half can still be open.
    #[error("the {agent:?} agent did not give its half back within {} ms", bound.as_millis())]
    DetachBound {
        /// The agent. The sender when both halves are out.
        agent: AgentKind,
        /// The bound.
        bound: Duration,
    },
    /// The backend did not join the halves handed back (a broken invariant).
    #[error("the endpoint's halves did not join: {0}")]
    Join(OpenError),
    /// The backend could not finish a reset or a retirement, for example
    /// within its own bound ([`OpenError::BoundExpired`]).
    #[error("the endpoint did not drain: {0}")]
    Drain(OpenError),
    /// A reset or a retirement returned more items than an endpoint can hold.
    #[error(
        "the endpoint still returned items after {} calls in one cycle",
        MAX_DRAIN_CALLS
    )]
    Endless,
    /// Every endpoint identity was used.
    #[error("endpoint identities exhausted")]
    Exhausted,
    /// A reset reopened the endpoint at another local address than the one
    /// it had bound: its receivers' bindings name the old one, so the
    /// endpoint fails rather than move silently (ACS 15721). A port 0
    /// publisher's move to a new port after `EADDRINUSE` is not this
    /// ([`Endpoints::allow_move`]).
    #[error("the endpoint reopened at {found}, not its bound {expected}")]
    AddressChanged {
        /// The address it had bound.
        expected: std::net::SocketAddr,
        /// The address it reopened at.
        found: std::net::SocketAddr,
    },
}

/// What [`Endpoints::poll`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointEvent {
    /// Both halves are attached: the endpoint is active.
    Opened(EndpointId),
    /// A reset finished and both agents hold the new halves: the endpoint
    /// is active again, at its next epoch.
    Reopened {
        /// The endpoint.
        endpoint: EndpointId,
        /// TX items the reset reported ([`EndpointEvent::Returned`]).
        returned: u32,
    },
    /// A retirement finished: the socket is closed, the entry gone.
    Retired {
        /// The endpoint.
        endpoint: EndpointId,
        /// TX items the retirement reported ([`EndpointEvent::Returned`]).
        returned: u32,
    },
    /// One TX item that a reset or a retirement reported: its report entry, for
    /// the sender's outcome accounting (phase 7). It was never sent, or its
    /// outcome is `Unknown`. An item that was sent, and whose release the
    /// backend saw, is not here: its flush reported it.
    Returned {
        /// The endpoint.
        endpoint: EndpointId,
        /// The item's report entry.
        entry: TxEntry,
    },
    /// A half of the endpoint stopped on a failure (karyos#1572). The table
    /// resets the endpoint, at once or when its interval ends.
    HalfFailed {
        /// The endpoint.
        endpoint: EndpointId,
        /// The agent that holds the half.
        agent: AgentKind,
        /// The address the endpoint is bound to.
        local: std::net::SocketAddr,
        /// Why.
        failure: BackendFailure,
    },
    /// A publisher's port 0 endpoint found its port taken at a reset and
    /// bound a new one ([`Endpoints::allow_move`], karyos#1636).
    /// [`EndpointEvent::Reopened`] follows once both agents hold the new
    /// halves.
    Moved {
        /// The endpoint.
        endpoint: EndpointId,
        /// The address it was bound to.
        from: std::net::SocketAddr,
        /// The address it is bound to now.
        to: std::net::SocketAddr,
    },
    /// A half of an endpoint that was failing already did not come back within
    /// the bound of the backend ([`Backend::detach_bound`]), and can still be
    /// open. [`EndpointEvent::Failed`] follows, with the first error.
    HalfOverdue {
        /// The endpoint.
        endpoint: EndpointId,
        /// The agent. The sender when both halves are out.
        agent: AgentKind,
        /// The bound.
        bound: Duration,
    },
    /// The endpoint failed: both halves are closed and the entry is gone.
    Failed {
        /// The endpoint.
        endpoint: EndpointId,
        /// Why.
        error: EndpointError,
    },
}

/// What a hand back is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Reset,
    Retire,
}

/// An agent's answer to an `Attach`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Pending,
    Attached,
}

/// Where one half of a failing entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// Its `Attach` was posted, answered or not: a `Detach` is due.
    Out,
    /// A `Detach` was posted; no answer yet.
    Detaching,
    /// Closed, refused, never posted or with a gone agent.
    Done,
}

/// How long the table has waited for a half that it wants back.
#[derive(Debug, Clone, Copy, Default)]
struct Called {
    /// The clock at the last poll that found it out (driver clock, ns);
    /// `None` before the first one, which can be the one that called it back.
    last: Option<u64>,
    /// The time from the first of those polls to the last (ns): a clock that
    /// steps back adds nothing, and one that jumps ahead counts.
    waited: u64,
    /// The commands that the agent had taken at the last poll that found no
    /// room for the call; `None` when no poll did.
    taken: Option<u64>,
}

impl Called {
    /// The agent has no room for the call and has taken `taken` commands so far.
    /// One that took any since the last such poll works, although its ring is
    /// full again, so the count starts again.
    fn no_room(&mut self, taken: u64) {
        if self.taken.is_some_and(|before| before != taken) {
            *self = Self::default();
        }
        self.taken = Some(taken);
    }

    /// Whether a half that is still out at `now` is past `bound`. Never at the
    /// first poll, also with a bound of zero: its agent may not have run since
    /// the call.
    fn expired(&mut self, now: u64, bound: Duration) -> bool {
        let Some(last) = self.last.replace(now) else {
            return false;
        };
        self.waited = self.waited.saturating_add(now.saturating_sub(last));
        Duration::from_nanos(self.waited) >= bound
    }
}

/// How long a reopen has waited for its address.
#[derive(Debug, Clone, Copy)]
struct Wait {
    /// When it was last tried (driver clock, ns).
    tried: u64,
    /// The time from the first try to the last one (ns): a clock that
    /// steps back adds nothing.
    waited: u64,
    /// The least time from the last try to the next one (ns).
    pause: u64,
    /// Why it waits without a bound; `None`: its address is in use, for
    /// [`REOPEN_BOUND`] at most.
    away: Option<Away>,
}

/// Why an endpoint waits without a bound for a socket ([`Endpoints::return_with_interface`]).
/// It holds no port meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Away {
    /// Its interface is gone, or its address is on none.
    InterfaceGone,
    /// There is an interface again, and another endpoint has the port by now.
    PortInUse,
}

impl Wait {
    /// The wait after the first try, at `now`.
    fn first(now: u64) -> Self {
        Self {
            tried: now,
            waited: 0,
            pause: REOPEN_PAUSE_MIN,
            away: None,
        }
    }

    /// The wait for an address in use after a try at `now`, `before` being the one so
    /// far. An endpoint that was away gave its port up, so it waits without a bound.
    fn in_use(before: Option<Self>, now: u64) -> Self {
        match before {
            None => Self::first(now),
            Some(before) if before.away.is_none() => before.again(now),
            before => Self::away(Away::PortInUse, before, now),
        }
    }

    /// The wait without a bound, for `why`, after a try at `now`, `before` being the one so
    /// far.
    fn away(why: Away, before: Option<Self>, now: u64) -> Self {
        let pause = before
            .filter(|before| before.away.is_some())
            .map_or(AWAY_PAUSE_MIN, |before| {
                before.pause.saturating_mul(2).min(AWAY_PAUSE_MAX)
            });
        Self {
            tried: now,
            waited: 0,
            pause,
            away: Some(why),
        }
    }

    /// The wait after one more try, at `now`.
    fn again(self, now: u64) -> Self {
        let waited = self.waited.saturating_add(now.saturating_sub(self.tried));
        Self {
            tried: now,
            waited,
            // The last try is due at the bound.
            pause: self
                .pause
                .saturating_mul(2)
                .min(REOPEN_PAUSE_MAX)
                .min(REOPEN_BOUND.saturating_sub(waited)),
            away: None,
        }
    }

    /// Where a wait whose pause is over stands in line at `now`; the least
    /// one is next. A clock that stepped back behind the last try says
    /// nothing about how long it has been due, so such a wait goes first,
    /// in the order of the last tries. Its next try is by the new clock, so
    /// it goes first once. Then the one that has been due longest.
    fn rank(&self, now: u64) -> (bool, u64) {
        (self.tried <= now, self.tried.saturating_add(self.pause))
    }
}

/// An entry's state.
enum State<B: Backend> {
    /// Both halves were posted; waiting for both answers. `reopen` holds
    /// the items a reset returned, for its [`EndpointEvent::Reopened`].
    Attaching {
        sender: Answer,
        receiver: Answer,
        reopen: Option<u32>,
    },
    /// Both agents hold their halves.
    Active,
    /// Waiting for both halves to come back.
    Detaching {
        purpose: Purpose,
        tx: Option<TxBack<B>>,
        rx: Option<RxBack<B>>,
        sender: bool,
        receiver: bool,
        called: Called,
    },
    /// Joined; its reset or retirement has answered [`Progress::NotYet`] and
    /// goes on in the next poll. `returned` counts its items so far.
    Draining { purpose: Purpose, returned: u32 },
    /// Reset, its socket closed, but its own address is still in use:
    /// waiting to try the reopen again (karyos#1573).
    Reopening { returned: u32, wait: Wait },
    /// Reopened, waiting for ring room to attach the halves.
    Reopened {
        tx: B::TxSeat,
        rx: B::RxSeat,
        returned: u32,
    },
    /// Bringing back and closing the halves after a failure.
    Failing {
        error: EndpointError,
        sender: Fate,
        receiver: Fate,
        called: Called,
        /// A half did not come back though it was called: it can still be open.
        lost: bool,
    },
}

struct Entry<B: Backend> {
    id: EndpointId,
    /// What the backend keeps of it.
    endpoint: B::Endpoint,
    /// What it was opened for.
    request: EndpointRequest,
    /// It is joined to a NAK control group ([`Endpoints::open_control_group`]).
    control_group: bool,
    /// A publisher's endpoint on port 0 ([`Endpoints::allow_move`]): a
    /// reset whose rebind of its port is refused (`EADDRINUSE`) binds a
    /// new ephemeral port instead of failing.
    movable: bool,
    /// A subscription holds it ([`Endpoints::pin`]): its address is what
    /// publishers send to, so it never moves.
    pinned: bool,
    /// A reset that finds no interface for its group waits for one
    /// ([`Endpoints::return_with_interface`]).
    returns: bool,
    /// The bound local address of the current epoch.
    local: std::net::SocketAddr,
    /// The unspecified address that it was asked for, if the driver bound it to
    /// its group instead ([`group_bind`]).
    asked: Option<std::net::SocketAddr>,
    /// The effective capabilities of the current epoch.
    capabilities: CapabilitySnapshot,
    state: State<B>,
    /// What it has proven of the work exposed on it.
    ended: EndedBefore,
    /// The epoch in which [`Endpoints::activity_changed`] last saw it active.
    noted: Option<karyos_io::backend::BackendEpoch>,
    /// The least interval between two requested resets (ns).
    backoff: u64,
    /// When the last requested reset started.
    last_reset: Option<u64>,
    /// A request was deferred since the last requested reset: the fault
    /// came back within the interval.
    deferred: bool,
    /// The epoch of a standing request kept for later: the endpoint not
    /// active, within its interval, or the command ring full. Served once
    /// in that epoch, dropped when the epoch changes; the sender asks once
    /// (#838). Other requests are dropped and asked again by their owner.
    waiting: Option<karyos_io::backend::BackendEpoch>,
    /// When the command ring last refused the kept standing request: it is
    /// tried again one endpoint interval later, never every poll; a clock
    /// behind it counts as an elapsed interval.
    refused_at: Option<u64>,
    /// A retirement could not start since the last poll. Its caller asks again
    /// every cycle for as long as it wants it.
    retire_refused: bool,
    /// An agent asked for a reset that could not start because an agent was in
    /// the way. It stands until no agent is: the one that asked may be the one
    /// that hangs, and never ask again.
    reset_refused: bool,
    /// How long the sender and the receiver agent have each kept it from the
    /// reset or the retirement that it waits for.
    wanted: [Called; 2],
}

impl<B: Backend> Entry<B> {
    /// The address that it keeps from others, for an add there. One that the
    /// driver bound to its group has the port as one at the address it was asked
    /// for.
    fn keeps(&self) -> std::net::SocketAddr {
        self.asked.unwrap_or(self.local)
    }
}

/// The first interval between two requested resets of an endpoint (ns).
pub const RESET_BACKOFF_MIN: u64 = 1_000_000_000;
/// The longest interval between two requested resets of an endpoint (ns).
pub const RESET_BACKOFF_MAX: u64 = 60_000_000_000;

/// How long a reset tries to bind the endpoint's own address again while it is
/// in use, and how long after a retirement its address counts as still closing
/// ([`Endpoints::vacated`]) (ns).
///
/// A closed socket can hold its port a little longer: a child process that
/// the driver's process just started has a copy of it until its `exec`, and
/// a receive shard has a handle until the receiver joins it. Both take
/// microseconds, or some milliseconds on a busy host, so one second is far
/// above them. It is not longer because nothing is sent or received
/// meanwhile, and a port that another program holds must end in a failure
/// that the user sees. It is also the least interval between two requested
/// resets ([`RESET_BACKOFF_MIN`]).
pub const REOPEN_BOUND: u64 = 1_000_000_000;
/// The pause after the first try of a reopen (ns). It doubles with each try
/// up to [`REOPEN_PAUSE_MAX`]: a child or a shard is gone soon, and a port
/// that another program holds is not worth a try every millisecond.
///
/// Each try is a few system calls on the conductor's thread, which in
/// [`super::ThreadingMode::Shared`] also moves the data. So one poll tries
/// at most one waiting endpoint, whatever their number.
const REOPEN_PAUSE_MIN: u64 = 1_000_000;
/// The longest pause between two tries of a reopen (ns), as for a lock that
/// a child process can hold (`karyos_sys::spawn_window`).
const REOPEN_PAUSE_MAX: u64 = 10_000_000;

/// The first and the longest pause between two tries of a reopen that waits without a bound,
/// for its interface or for the port that it gave up meanwhile (ns).
const AWAY_PAUSE_MIN: u64 = 10_000_000;
const AWAY_PAUSE_MAX: u64 = 1_000_000_000;

/// The endpoint table's counters; checked, sticky on overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EndpointCounters {
    /// Endpoints that failed ([`EndpointEvent::Failed`]).
    pub failed: u64,
    /// Reset requests received from the agents, a stopped half's included.
    pub reset_requests: u64,
    /// Resets started for a request.
    pub resets: u64,
    /// Requests deferred: the endpoint was reset less than its interval
    /// ago (a reset storm, bounded by the doubling interval).
    pub resets_deferred: u64,
    /// Requests ignored: the endpoint was unknown or not active (a
    /// duplicate while a reset is in flight).
    pub requests_ignored: u64,
    /// Requested resets that could not start ([`Endpoints::reset`]
    /// failed), each counted once: an ordinary request's owner asks again;
    /// a standing one is tried again by the table while only the command
    /// ring is full, and dropped otherwise.
    pub resets_refused: u64,
    /// Tries of a standing reset request after the command ring refused
    /// it, at most one per endpoint interval (#838).
    pub standing_retries: u64,
    /// Standing reset requests dropped on an error other than a full
    /// command ring (the agent gone, a broken invariant).
    pub standing_dropped: u64,
    /// Resets of a publisher's port 0 endpoint whose port another socket
    /// took while it was closed: the endpoint reopened on a new ephemeral
    /// port ([`Endpoints::allow_move`]).
    pub ports_moved: u64,
    /// Resets that found the endpoint's own address in use and waited for it
    /// (karyos#1573), each counted once, whether it was free in time or not.
    pub reopens_waited: u64,
    /// An increment did not apply.
    pub overflowed: bool,
}

impl EndpointCounters {
    fn bump(&mut self, field: fn(&mut Self) -> &mut u64) {
        let mut overflowed = self.overflowed;
        let value = field(self);
        match value.checked_add(1) {
            Some(next) => *value = next,
            None => overflowed = true,
        }
        self.overflowed = overflowed;
    }
}

/// The conductor's endpoint table.
pub struct Endpoints<B: Backend> {
    entries: Vec<Entry<B>>,
    /// After the entries, so that it is dropped after the last endpoint.
    backend: B,
    /// [`Backend::detach_bound`], asked once.
    detach_bound: Option<Duration>,
    /// [`Backend::isolates_paths`], asked once.
    isolates_paths: bool,
    /// [`Backend::supports_managed_guards`], asked once, and `false` on a host
    /// where the gate has no clock.
    supports_managed_guards: bool,
    max: usize,
    next: Option<InstanceId>,
    report: TxReport,
    counters: EndpointCounters,
    /// Opens and reopens refused for a required capability
    /// (`capability missing`, SPEC §16.8); checked, never wraps.
    missing: u64,
    /// The bound addresses of retired endpoints and when they closed (driver
    /// clock, ns), the oldest first; at most `max`, so it never grows
    /// ([`Endpoints::vacated`]).
    vacated: std::collections::VecDeque<(std::net::SocketAddr, u64)>,
    /// The halves of endpoints that failed at the bound before their agent had
    /// room for the call: it follows as soon as there is some. At most two per
    /// endpoint, since none opens while one is here ([`Endpoints::open`]).
    uncalled: Vec<(EndpointId, AgentKind)>,
    /// The clock at the last poll (ns).
    polled: u64,
    /// The last poll tried a waiting reopen again ([`Endpoints::retried`]).
    retried: bool,
    /// How many endpoints [`Endpoints::activity_changed`] last saw active.
    active: usize,
    /// Tests: each reset binds a socket to the endpoint's address between
    /// its close and its rebind, as another process taking the port would
    /// ([`Endpoints::occupy_on_reset`]).
    #[cfg(test)]
    occupy_on_reset: bool,
    /// Tests: the sockets [`Endpoints::occupy_on_reset`] bound, held.
    #[cfg(test)]
    occupied: Vec<std::net::UdpSocket>,
    /// Tests: the port a moved endpoint gets next, as if the kernel chose it;
    /// 0 leaves the choice to the kernel.
    #[cfg(test)]
    next_port: u16,
    /// Tests: runs when the table is dropped.
    #[cfg(test)]
    pub(crate) on_drop: Option<super::test_backend::OnDrop>,
}

impl<B: Backend> std::fmt::Debug for Endpoints<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoints")
            .field("entries", &self.entries.len())
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

/// Reset and retire calls of one endpoint in one poll before it is abandoned:
/// each call returns up to a report's worth of items, and an endpoint holds
/// at most `MAX_TX_SLOTS` of them.
const MAX_DRAIN_CALLS: u32 = 4096;

/// Whether `error` says that no interface has the address or the index that was asked
/// for, or that there is no route to choose one by.
///
/// One that waits already goes on (`waits`) if the system did not answer which one it is.
fn interface_gone(error: &karyos_io::backend::OpenError, waits: bool) -> bool {
    /// `ENXIO` and `ENODEV`, the same on Linux and macOS.
    const NONE: [i32; 2] = [6, 19];
    matches!(error, karyos_io::backend::OpenError::Os { operation, errno }
        if (waits && operation.starts_with("netlink"))
            || NONE.contains(errno)
            || std::io::Error::from_raw_os_error(*errno).kind()
                == std::io::ErrorKind::AddrNotAvailable)
}

/// The pause between two rounds of a stop ([`Endpoints::reclaim`]).
const STOP_PAUSE: Duration = Duration::from_millis(1);

/// The link of `agent`.
fn link_of<B: Backend, T: StreamTerms>(
    links: &AgentLinks<B, T>,
    agent: AgentKind,
) -> &AgentLink<B, T> {
    match agent {
        AgentKind::Sender => &links.sender,
        AgentKind::Receiver => &links.receiver,
    }
}

impl<B: Backend> Endpoints<B> {
    /// A table over `backend`, sized for the agents of `config`: at most
    /// their `max_endpoints` endpoints, so no agent refuses a half for room.
    ///
    /// Every driver over a backend makes its table here, so this is where a
    /// backend is compared with the contract: one that is written for a version
    /// that this core does not serve ([`Backend::CONTRACT`]) fails the build,
    /// with a text that names both versions.
    #[must_use]
    pub fn new(config: &AgentConfig, backend: B) -> Self {
        const { ContractCheck::<B>::FITS };
        let max = config.max_endpoints;
        Self {
            entries: Vec::with_capacity(max),
            detach_bound: backend.detach_bound(),
            isolates_paths: backend.isolates_paths(),
            supports_managed_guards: backend.supports_managed_guards()
                && crate::guard_gate::HAS_HOST_CLOCK,
            backend,
            max,
            next: Some(InstanceId::FIRST),
            report: TxReport::new(),
            counters: EndpointCounters::default(),
            missing: 0,
            vacated: std::collections::VecDeque::with_capacity(max),
            uncalled: Vec::with_capacity(max.saturating_mul(2)),
            polled: 0,
            retried: false,
            active: 0,
            #[cfg(test)]
            occupy_on_reset: false,
            #[cfg(test)]
            occupied: Vec::new(),
            #[cfg(test)]
            next_port: 0,
            #[cfg(test)]
            on_drop: None,
        }
    }

    /// Lets `endpoint`, a publisher's, move to a new ephemeral port when a
    /// reset cannot bind its port again (`EADDRINUSE`): a publisher that
    /// asked for port 0 was never promised a port, and its receivers
    /// re-establish on the new one through the reset's re-announce. Not an
    /// endpoint bound to a fixed port, nor one a subscription or an
    /// authenticated publication holds ([`Endpoints::pin`]): a reset of
    /// those that cannot rebind fails the endpoint.
    pub fn allow_move(&mut self, endpoint: EndpointId) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) {
            entry.movable = entry.request.local.port() == 0 && entry.request.multicast.is_none();
        }
    }

    /// The driver backend holding this pool's endpoints.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Keeps `endpoint` at its address for good: a subscription holds it,
    /// and publishers send to that address.
    pub fn pin(&mut self, endpoint: EndpointId) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) {
            entry.pinned = true;
        }
    }

    /// A reset of `endpoint` that finds its interface gone waits until there is one
    /// again, for as long as it takes, instead of failing the endpoint: it is a path of
    /// a channel, whose other paths go on (ADR-0158 decision 5).
    pub(crate) fn return_with_interface(&mut self, endpoint: EndpointId) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) {
            entry.returns = true;
        }
    }

    /// Whether `endpoint` failed for good, or is about to.
    pub(crate) fn has_failed(&self, endpoint: EndpointId) -> bool {
        let entry = self.entries.iter().find(|entry| entry.id == endpoint);
        entry.is_none_or(|entry| matches!(entry.state, State::Failing { .. }))
    }

    /// Why `endpoint` waits without a bound for a socket, if it does
    /// ([`Endpoints::return_with_interface`]).
    pub(crate) fn away(&self, endpoint: EndpointId) -> Option<Away> {
        let entry = self.entries.iter().find(|entry| entry.id == endpoint)?;
        match &entry.state {
            State::Reopening { wait, .. } => wait.away,
            _ => None,
        }
    }

    /// Whether the `paths` of one channel to a group, each with whether the channel
    /// gives its address, are on interfaces of their own, as their backend reports
    /// them ([`CapabilitySnapshot::interface`]); by the rules of [`paths`]. It asks
    /// the endpoints and not the system, since one that is shared can be on an
    /// interface which its address has left. One that failed for good, or is about
    /// to, is not compared: it takes no other path's place. It allocates nothing. At
    /// most [`paths::MAX_PATHS`].
    #[must_use]
    pub(crate) fn paths_apart(&self, paths: impl IntoIterator<Item = (EndpointId, bool)>) -> bool {
        let at = self.places(paths);
        paths::findings(&at, self.isolates_paths).next().is_none()
    }

    /// Whether the path `new` is on another interface than each path of `held`, the
    /// ones that its channel has, by the rules of [`Self::paths_apart`]. Two held
    /// paths that share an interface by now do not refuse it: that is found and
    /// reported for them ([`paths::PathWatch`]), and they say where they are. One
    /// that cannot say it does refuse it. It allocates nothing: a retry in the duty
    /// cycle asks it (karyos#1606).
    #[must_use]
    pub(crate) fn path_apart(
        &self,
        new: (EndpointId, bool),
        held: impl IntoIterator<Item = (EndpointId, bool)>,
    ) -> bool {
        let at = self.places(std::iter::once(new).chain(held));
        paths::findings(&at, self.isolates_paths).all(|finding| match finding.places() {
            (one, Some(_)) => one != 0,
            (_, None) => false,
        })
    }

    /// The `paths`, at most [`paths::MAX_PATHS`], as the comparison takes them.
    fn places(
        &self,
        paths: impl IntoIterator<Item = (EndpointId, bool)>,
    ) -> [Option<PathAt>; paths::MAX_PATHS] {
        let mut at = [None; paths::MAX_PATHS];
        for (at, (endpoint, addressed)) in at.iter_mut().zip(paths) {
            let entry = self.entries.iter().find(|entry| entry.id == endpoint);
            *at = entry
                .filter(|entry| !matches!(entry.state, State::Failing { .. }))
                .map(|entry| PathAt {
                    endpoint,
                    addressed,
                    interface: entry.capabilities.interface,
                });
        }
        at
    }

    /// `endpoint` as a path to a group, if it is one and is active: only then does
    /// its interface say where it sends and receives now.
    pub(crate) fn active_group_path(&self, endpoint: EndpointId) -> Option<PathAt> {
        let entry = self.entries.iter().find(|entry| entry.id == endpoint)?;
        if !matches!(entry.state, State::Active) {
            return None;
        }
        let request = &entry.request;
        let addressed = match request.multicast {
            Some(_) => paths::names_address(request.multicast),
            None if request.group_tx.is_some() => !request.local.ip().is_unspecified(),
            None => return None,
        };
        Some(PathAt {
            endpoint,
            addressed,
            interface: entry.capabilities.interface,
        })
    }

    /// The address that a channel gives `endpoint` as a path to a group, for a
    /// message, and the interface it reports.
    pub(crate) fn path_place(
        &self,
        endpoint: EndpointId,
    ) -> Option<(std::net::IpAddr, Option<u32>)> {
        let entry = self.entries.iter().find(|entry| entry.id == endpoint)?;
        let address = match entry.request.multicast.map(|config| config.interface) {
            Some(InterfaceSel::Address(address)) => address.into(),
            _ => entry.request.local.ip(),
        };
        Some((address, entry.capabilities.interface))
    }

    /// Whether an endpoint became active, stopped being so or was reset since the
    /// last call.
    pub(crate) fn activity_changed(&mut self) -> bool {
        let (mut active, mut changed) = (0_usize, false);
        for entry in &mut self.entries {
            let now = matches!(entry.state, State::Active).then_some(entry.capabilities.epoch);
            // Written only when it differs: this runs in every poll.
            if entry.noted != now {
                entry.noted = now;
                changed = true;
            }
            active = active.saturating_add(usize::from(now.is_some()));
        }
        // One that was active is gone.
        if active != self.active {
            self.active = active;
            changed = true;
        }
        changed
    }

    /// Tests: every later reset finds its endpoint's address taken by
    /// another socket between the close and the rebind.
    #[cfg(test)]
    pub fn occupy_on_reset(&mut self) {
        self.occupy_on_reset = true;
    }

    /// Tests: every later move of an endpoint takes it to `port`, as if the
    /// kernel chose that one; 0 leaves the choice to the kernel.
    #[cfg(test)]
    pub fn move_to(&mut self, port: u16) {
        self.next_port = port;
    }

    /// Tests: the sockets that took reset endpoints' addresses, handed
    /// over (they keep the addresses while held).
    #[cfg(test)]
    pub fn take_occupied(&mut self) -> Vec<std::net::UdpSocket> {
        std::mem::take(&mut self.occupied)
    }

    /// Each endpoint's effective capabilities of its current epoch, failing
    /// ones included (M3: the conductor publishes them to tools).
    pub fn capabilities(&self) -> impl Iterator<Item = (EndpointId, &CapabilitySnapshot)> + '_ {
        self.entries
            .iter()
            .map(|entry| (entry.id, &entry.capabilities))
    }

    /// Opens and reopens refused because a required capability was not
    /// active (`capability missing`, SPEC §16.8).
    #[must_use]
    pub fn missing(&self) -> u64 {
        self.missing
    }

    /// Counts `error` in [`Endpoints::missing`] when a required capability
    /// refused the open; a count at `u64::MAX` stays there.
    fn count_missing(&mut self, error: &OpenError) {
        if matches!(error, OpenError::RequiredCapability { .. })
            && let Some(next) = self.missing.checked_add(1)
        {
            self.missing = next;
        }
    }

    /// The endpoints in the table, failing ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The endpoints that the table still has room for.
    pub(crate) fn free(&self) -> usize {
        self.max.saturating_sub(self.entries.len())
    }

    /// The interface that `endpoint` reports in its current epoch.
    pub(crate) fn interface(&self, endpoint: EndpointId) -> Option<u32> {
        let mut entries = self.entries.iter();
        entries
            .find(|entry| entry.id == endpoint)?
            .capabilities
            .interface
    }

    /// The current epoch of `endpoint`.
    pub(crate) fn epoch(&self, endpoint: EndpointId) -> Option<karyos_io::backend::BackendEpoch> {
        let entry = self.entries.iter().find(|entry| entry.id == endpoint)?;
        Some(entry.capabilities.epoch)
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `endpoint` is active: both agents hold its halves.
    #[must_use]
    pub fn is_active(&self, endpoint: EndpointId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.id == endpoint && matches!(entry.state, State::Active))
    }

    /// The bound local address of `endpoint` in its current epoch (a
    /// port 0 bind resolved by the kernel).
    #[must_use]
    pub fn local_address(&self, endpoint: EndpointId) -> Option<std::net::SocketAddr> {
        self.entries
            .iter()
            .find(|entry| entry.id == endpoint)
            .map(|entry| entry.local)
    }

    /// What `endpoint` has proven of the work exposed on it, now and later.
    pub(crate) fn ended_before(&self, endpoint: EndpointId) -> Option<EndedBefore> {
        self.entries
            .iter()
            .find(|entry| entry.id == endpoint)
            .map(|entry| entry.ended.clone())
    }

    /// Whether `bind`, a fixed port, belongs for a moment to an endpoint that
    /// is retiring, being reset or waiting to reopen, so that a new one there
    /// must wait. A retiring one keeps the address until both halves come back
    /// (karyos#994) and the backend is done, and one that fails for good until
    /// its halves are back. One that is being reset keeps it until both agents
    /// hold the new halves: it opens there again, and while it waits to reopen
    /// it has no socket, so a new endpoint would take its port (karyos#1573). One that
    /// waits without a bound for its interface does not keep it: otherwise no other one
    /// could ever be there.
    /// A port 0 bind never conflicts.
    ///
    /// `multicast` is the group that the new endpoint joins, if any. Over a
    /// backend with isolated paths ([`Backend::isolates_paths`]) the endpoints
    /// of a group on two interfaces share its port, so one of them does not make
    /// an add on the other interface wait. Over any other one it does.
    ///
    /// The wait for a half ends at [`Backend::detach_bound`]. Without that
    /// bound, as over sockets, one that never comes back keeps the address
    /// reserved until the driver closes.
    #[must_use]
    pub fn reserved(&self, bind: std::net::SocketAddr, multicast: Option<MulticastConfig>) -> bool {
        bind.port() != 0
            && self.entries.iter().any(|entry| {
                entry.keeps() == bind
                    && !(self.isolates_paths
                        && on_two_interfaces(entry.request.multicast, multicast))
                    && matches!(
                        entry.state,
                        State::Detaching { .. }
                            | State::Draining { .. }
                            | State::Reopened { .. }
                            | State::Attaching {
                                reopen: Some(_),
                                ..
                            }
                            | State::Failing { .. }
                            | State::Reopening {
                                wait: Wait { away: None, .. },
                                ..
                            }
                    )
            })
    }

    /// Whether `endpoint` is failing for good: a half of it is still to come
    /// back, and then it leaves the table.
    #[must_use]
    pub fn is_failing(&self, endpoint: EndpointId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.id == endpoint && matches!(entry.state, State::Failing { .. }))
    }

    /// Whether an endpoint bound to `bind` retired less than [`REOPEN_BOUND`]
    /// before `now` (driver clock, ns): its socket is closed, but a copy of it
    /// can still hold the port, so a new endpoint that finds the address in
    /// use may succeed a little later (karyos#1573). A clock behind the
    /// retirement (stepped back) counts as past it: the caller then gets the
    /// error of the open. The next poll forgets the address, so it does not
    /// count again once the clock has caught up.
    #[must_use]
    pub fn vacated(&self, bind: std::net::SocketAddr, now: u64) -> bool {
        self.vacated
            .iter()
            .any(|(local, at)| *local == bind && !elapsed(*at, now, REOPEN_BOUND))
    }

    /// Notes that the endpoint at `local` closed for good at `now`.
    fn vacate(&mut self, local: std::net::SocketAddr, now: u64) {
        self.vacated
            .retain(|(held, at)| *held != local && !elapsed(*at, now, REOPEN_BOUND));
        if self.vacated.len() >= self.max {
            self.vacated.pop_front();
        }
        self.vacated.push_back((local, now));
    }

    fn index(&self, endpoint: EndpointId) -> Result<usize, EndpointError> {
        self.entries
            .iter()
            .position(|entry| entry.id == endpoint)
            .ok_or(EndpointError::Unknown(endpoint))
    }

    /// Opens an endpoint for `request` and attaches its halves to the agents;
    /// [`EndpointEvent::Opened`] follows once both answered.
    ///
    /// # Errors
    ///
    /// [`EndpointError::TableFull`], [`EndpointError::Agent`] when a ring
    /// has no room, [`EndpointError::Open`],
    /// [`EndpointError::Exhausted`]: nothing is left open or posted. An
    /// [`EndpointError::Agent`] after the sender's half was posted (the
    /// receiver gone) leaves a failing entry that brings that half back.
    pub fn open<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        request: EndpointRequest,
    ) -> Result<EndpointId, EndpointError> {
        self.open_for(links, request, false)
    }

    /// [`Endpoints::open`] for the endpoint of a NAK control group: the receiver
    /// knows it as one from its attachment on, also after a reset, and takes
    /// only NAKs from it (karyos#1695). On Linux it is bound to its group, so
    /// that the unicast datagrams of the port are left to the endpoints which
    /// read them ([`group_bind`]).
    ///
    /// # Errors
    ///
    /// As [`Endpoints::open`].
    pub(crate) fn open_control_group<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        request: EndpointRequest,
    ) -> Result<EndpointId, EndpointError> {
        self.open_for(links, request, true)
    }

    /// One open of `request`. Whatever the backend did with an identity, it never
    /// gets it again.
    fn open_one(
        &mut self,
        request: &EndpointRequest,
    ) -> Result<(EndpointId, Opened<B>), EndpointError> {
        let instance = self.next.ok_or(EndpointError::Exhausted)?;
        self.next = instance.next().ok();
        let id = EndpointId(instance.get().get());
        Ok((id, self.backend.open(request, instance)))
    }

    fn open_for<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        mut request: EndpointRequest,
        control_group: bool,
    ) -> Result<EndpointId, EndpointError> {
        if self.entries.len() >= self.max {
            return Err(EndpointError::TableFull);
        }
        // The old half still counts for the agent, which has no room for more.
        if let Some(&(_, agent)) = self.uncalled.first() {
            return Err(EndpointError::Agent(AgentError::Busy(agent)));
        }
        let to_sender = links.sender.prepare().map_err(EndpointError::Agent)?;
        let to_receiver = links.receiver.prepare().map_err(EndpointError::Agent)?;
        let at_group = if control_group {
            group_bind(&request)
        } else {
            None
        };
        let mut asked = None;
        let (mut id, mut opened) = self.open_one(&at_group.unwrap_or(request))?;
        if at_group.is_some() && matches!(opened, Err(OpenError::InvalidConfig { .. })) {
            // The backend takes no such address: as any other endpoint then.
            (id, opened) = self.open_one(&request)?;
        } else if let Some(at_group) = at_group {
            asked = Some(request.local);
            request = at_group;
        }
        let (endpoint, seats) = opened.map_err(|error| {
            self.count_missing(&error);
            EndpointError::Open(error)
        })?;
        let Seats {
            tx,
            rx,
            capabilities,
        } = seats;
        let local = capabilities.local;
        // Whoever finds the address in use from here on finds this one.
        let keeps = asked.unwrap_or(local);
        self.vacated.retain(|(held, _)| *held != keeps);
        // A failed sender commit drops the endpoint and both seats: nothing was
        // posted.
        links
            .sender
            .commit(to_sender, |reply| AgentCommand::Attach {
                reply,
                endpoint: id,
                seat: HalfSeat::Tx(tx),
                control_group,
            })
            .map_err(EndpointError::Agent)?;
        let state = match links
            .receiver
            .commit(to_receiver, |reply| AgentCommand::Attach {
                reply,
                endpoint: id,
                seat: HalfSeat::Rx(rx),
                control_group,
            }) {
            Ok(()) => State::Attaching {
                sender: Answer::Pending,
                receiver: Answer::Pending,
                reopen: None,
            },
            Err(error) => {
                self.entries.push(Entry {
                    id,
                    endpoint,
                    request,
                    control_group,
                    movable: false,
                    pinned: false,
                    returns: false,
                    local,
                    asked,
                    capabilities,
                    noted: None,
                    backoff: RESET_BACKOFF_MIN,
                    last_reset: None,
                    deferred: false,
                    waiting: None,
                    refused_at: None,
                    retire_refused: false,
                    reset_refused: false,
                    wanted: [Called::default(); 2],
                    ended: EndedBefore::default(),
                    state: State::Failing {
                        error: EndpointError::Agent(error.clone()),
                        sender: Fate::Out,
                        receiver: Fate::Done,
                        called: Called::default(),
                        lost: false,
                    },
                });
                return Err(EndpointError::Agent(error));
            }
        };
        self.entries.push(Entry {
            id,
            endpoint,
            request,
            control_group,
            movable: false,
            pinned: false,
            returns: false,
            local,
            asked,
            capabilities,
            state,
            ended: EndedBefore::default(),
            noted: None,
            backoff: RESET_BACKOFF_MIN,
            last_reset: None,
            deferred: false,
            waiting: None,
            refused_at: None,
            retire_refused: false,
            reset_refused: false,
            wanted: [Called::default(); 2],
        });
        Ok(id)
    }

    /// Resets an active endpoint: its halves come back, it is reset,
    /// reopened at its next epoch and attached again
    /// ([`EndpointEvent::Reopened`]). The reopen binds the address the
    /// endpoint had bound (a port-0 endpoint keeps its port), so receivers'
    /// bindings keyed by it stay valid. When that port is in use
    /// (`EADDRINUSE`), a publisher's port 0 endpoint
    /// ([`Endpoints::allow_move`]) binds a new ephemeral port instead,
    /// counted in [`EndpointCounters::ports_moved`]; its sender announces
    /// again so its receivers bind the new source. Any other endpoint waits
    /// for its port, at most [`REOPEN_BOUND`] over later polls
    /// ([`EndpointError::StillInUse`] then). Any other reopen that
    /// fails, or that comes back at another address
    /// ([`EndpointError::AddressChanged`]), fails the endpoint:
    /// [`EndpointEvent::Failed`] follows and the entry leaves the table. The sender requests resets itself through
    /// [`AgentEvent::ResetRequested`], which [`Endpoints::poll`] serves
    /// under a doubling interval.
    ///
    /// # Errors
    ///
    /// [`EndpointError::Unknown`], [`EndpointError::Busy`] unless active,
    /// [`EndpointError::Agent`] when a ring has no room (nothing posted).
    pub fn reset<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        endpoint: EndpointId,
    ) -> Result<(), EndpointError> {
        self.detach(links, endpoint, Purpose::Reset)?;
        // Any reset serves a deferred request: its new epoch is what the
        // request asked for.
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) {
            entry.waiting = None;
            entry.refused_at = None;
        }
        Ok(())
    }

    /// Retires an active endpoint: its halves come back and its socket
    /// closes ([`EndpointEvent::Retired`]). One that waits to reopen has no
    /// socket, no halves and nothing to report: it is gone when this
    /// returns, without an event (karyos#1573).
    ///
    /// # Errors
    ///
    /// As [`Endpoints::reset`].
    pub fn retire<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        endpoint: EndpointId,
    ) -> Result<(), EndpointError> {
        let index = self.index(endpoint)?;
        if let Some(entry) = self.entries.get(index)
            && let State::Reopening { wait, .. } = &entry.state
        {
            let (keeps, tried, away) = (entry.keeps(), wait.tried, wait.away);
            self.entries.swap_remove(index);
            if away.is_some() {
                return Ok(());
            }
            // The last try found the address in use, so it can be a copy of
            // the endpoint's own socket that holds it. A clock that stepped
            // back since then does not date the note ahead of itself.
            self.vacate(keeps, tried.min(self.polled));
            return Ok(());
        }
        let begun = self.detach(links, endpoint, Purpose::Retire);
        if begun.is_err()
            && let Some(entry) = self.entries.get_mut(index)
        {
            entry.retire_refused = true;
        }
        begun
    }

    fn detach<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        endpoint: EndpointId,
        purpose: Purpose,
    ) -> Result<(), EndpointError> {
        let index = self.index(endpoint)?;
        let entry = self
            .entries
            .get_mut(index)
            .ok_or(EndpointError::Unknown(endpoint))?;
        if !matches!(entry.state, State::Active) {
            return Err(EndpointError::Busy(endpoint));
        }
        let to_sender = links.sender.prepare().map_err(EndpointError::Agent)?;
        let to_receiver = links.receiver.prepare().map_err(EndpointError::Agent)?;
        // A failed sender commit posts nothing: the entry stays active.
        links
            .sender
            .commit(to_sender, |reply| AgentCommand::Detach { reply, endpoint })
            .map_err(EndpointError::Agent)?;
        // The receiver gone: its half never comes back; the join then
        // fails and the endpoint is reported failed.
        let receiver_gone = links
            .receiver
            .commit(to_receiver, |reply| AgentCommand::Detach {
                reply,
                endpoint,
            })
            .is_err();
        entry.state = State::Detaching {
            purpose,
            tx: None,
            rx: None,
            sender: false,
            receiver: receiver_gone,
            called: Called::default(),
        };
        // The wait for the call is over, and is no part of a later one.
        entry.wanted = [Called::default(); 2];
        entry.reset_refused = false;
        Ok(())
    }

    /// Serves the agents' endpoint answers and their reset requests at
    /// `now` (driver clock, ns), and advances every entry, reporting
    /// endpoint events to `on_event` (failures are counted); other agent
    /// events go to `other`.
    pub fn poll<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        now: u64,
        mut on_event: impl FnMut(EndpointEvent),
        mut other: impl FnMut(AgentEvent<B, T>),
    ) {
        // The clock stepped back: how old the notes are is not known.
        if now < self.polled {
            self.vacated.clear();
        }
        self.polled = now;
        // Before anything else takes the room that an agent made.
        self.call_back_gone(links);
        for link in [&links.sender, &links.receiver] {
            while let Some(event) = link.take_event() {
                if let AgentEvent::ResetRequested { endpoint, standing } = event {
                    self.requested(links, endpoint, standing, now);
                    continue;
                }
                if let AgentEvent::HalfFailed {
                    endpoint, epoch, ..
                } = event
                {
                    if let Some(failed) = self.half_failed(&event) {
                        on_event(failed);
                        self.requested(links, endpoint, Some(epoch), now);
                    }
                    continue;
                }
                if let Some(event) = self.answer(event) {
                    other(event);
                }
            }
        }
        // A kept standing request: dropped once its epoch has passed,
        // served once the endpoint is active and its interval ended.
        for index in 0..self.entries.len() {
            let Some(entry) = self.entries.get_mut(index) else {
                break;
            };
            if entry
                .waiting
                .is_some_and(|epoch| epoch != entry.capabilities.epoch)
            {
                entry.waiting = None;
                entry.refused_at = None;
            }
            let due = entry.waiting.is_some()
                && entry
                    .refused_at
                    .is_none_or(|at| elapsed(at, now, entry.backoff))
                && matches!(entry.state, State::Active)
                && entry
                    .last_reset
                    .is_none_or(|at| elapsed(at, now, entry.backoff));
            if due {
                if entry.refused_at.is_some() {
                    self.counters.bump(|c| &mut c.standing_retries);
                }
                let endpoint = entry.id;
                let standing = self
                    .entries
                    .get_mut(index)
                    .and_then(|entry| entry.waiting.take());
                self.serve_request(links, endpoint, standing, now);
            }
        }
        let turn = self.next_reopen(now);
        self.retried = turn.is_some();
        // Backwards, so a removed entry never makes the loop skip another,
        // and `turn` still names its entry when the loop reaches it.
        // Each entry fails at most once, so at most `max` failures.
        let (mut failed, mut overflowed) = (0usize, false);
        for index in (0..self.entries.len()).rev() {
            self.advance(links, index, now, turn, &mut |event: EndpointEvent| {
                if matches!(event, EndpointEvent::Failed { .. }) {
                    match failed.checked_add(1) {
                        Some(next) => failed = next,
                        None => overflowed = true,
                    }
                }
                on_event(event);
            });
        }
        self.call_back_gone(links);
        for _ in 0..failed {
            self.counters.bump(|c| &mut c.failed);
        }
        self.counters.overflowed |= overflowed;
    }

    /// The answer of [`Backend::isolates_paths`].
    pub(crate) const fn isolates_paths(&self) -> bool {
        self.isolates_paths
    }

    /// The answer of [`Backend::has_address`] now.
    pub(crate) fn has_address(&self, interface: u32) -> Option<bool> {
        self.backend.has_address(interface)
    }

    /// The answer of [`Backend::on_interface`] now.
    pub(crate) fn on_interface(
        &self,
        interface: u32,
        address: std::net::IpAddr,
    ) -> Option<OnInterface> {
        self.backend.on_interface(interface, address)
    }

    /// Whether a network publication may name a managed guard: the backend
    /// answers so ([`Backend::supports_managed_guards`]), and the gate has a
    /// clock on this host.
    pub(crate) const fn supports_managed_guards(&self) -> bool {
        self.supports_managed_guards
    }

    /// Tests: the backend, to change what it does next.
    #[cfg(test)]
    pub(crate) fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The backend's own work at `now` ([`Backend::poll`]), after
    /// [`Endpoints::poll`]; `false` when nothing is left to serve.
    pub(crate) fn poll_backend(&mut self, now: u64) -> bool {
        self.backend.poll(now)
    }

    /// The current values of the backend's own counters
    /// ([`Backend::read_backend_counters`]).
    pub(crate) fn read_backend_counters(&mut self, values: &mut [u64]) {
        self.backend.read_backend_counters(values);
    }

    /// Whether the last poll tried a waiting reopen again. That is work: a
    /// driver that went idle after it would make the other endpoints that
    /// are due wait one idle sleep each. A wait without a try is none.
    pub(crate) fn retried(&self) -> bool {
        self.retried
    }

    /// The table's counters.
    #[must_use]
    pub fn counters(&self) -> EndpointCounters {
        self.counters
    }

    /// A reset request from the sender at `now` (driver clock, ns): the
    /// endpoint is reset if it is active and its last requested reset is
    /// at least its interval old. A request within the interval is
    /// deferred, and the next reset doubles the interval (up to
    /// [`RESET_BACKOFF_MAX`]); a reset after a clean interval starts over
    /// at [`RESET_BACKOFF_MIN`]. A standing request (tagged with its epoch,
    /// #838) that cannot be served now (the endpoint not active, within its
    /// interval, or the command ring full) is kept and served by
    /// [`Endpoints::poll`] once in that epoch; another epoch drops it.
    /// Other requests are dropped then, and their owner asks again while
    /// the need holds.
    fn requested<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        endpoint: EndpointId,
        standing: Option<karyos_io::backend::BackendEpoch>,
        now: u64,
    ) {
        self.counters.bump(|c| &mut c.reset_requests);
        self.serve_request(links, endpoint, standing, now);
    }

    /// Serves a reset request for `endpoint` at `now`, or defers it; a
    /// standing one of the entry's epoch is kept when it cannot be served.
    fn serve_request<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        endpoint: EndpointId,
        standing: Option<karyos_io::backend::BackendEpoch>,
        now: u64,
    ) {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) else {
            self.counters.bump(|c| &mut c.requests_ignored);
            return;
        };
        // A standing request of an older epoch: that epoch's reset is done.
        let standing = match standing {
            Some(epoch) if epoch != entry.capabilities.epoch => {
                self.counters.bump(|c| &mut c.requests_ignored);
                return;
            }
            standing => standing,
        };
        if !matches!(entry.state, State::Active) {
            match standing {
                Some(epoch) => {
                    // A fault while its reset is in flight: the next reset
                    // doubles the interval, as a deferral does. Not before
                    // a first reset (the endpoint still opening), nor once
                    // its interval has elapsed.
                    if entry
                        .last_reset
                        .is_some_and(|at| !elapsed(at, now, entry.backoff))
                    {
                        entry.deferred = true;
                    }
                    entry.waiting = Some(epoch);
                }
                None => {
                    if matches!(entry.state, State::Attaching { .. })
                        && entry
                            .last_reset
                            .is_none_or(|at| elapsed(at, now, entry.backoff))
                    {
                        entry.reset_refused = true;
                    }
                    self.counters.bump(|c| &mut c.requests_ignored);
                }
            }
            return;
        }
        // A clock behind the last reset (stepped back) counts as an
        // elapsed interval: deferring until it catches up would break the
        // interval's bound.
        if let Some(at) = entry.last_reset
            && !elapsed(at, now, entry.backoff)
        {
            entry.deferred = true;
            if let Some(epoch) = standing
                && entry.waiting.replace(epoch).is_some()
            {
                return;
            }
            self.counters.bump(|c| &mut c.resets_deferred);
            return;
        }
        let backoff = if entry.deferred {
            entry
                .backoff
                .checked_mul(2)
                .map_or(RESET_BACKOFF_MAX, |doubled| doubled.min(RESET_BACKOFF_MAX))
        } else {
            RESET_BACKOFF_MIN
        };
        match self.reset(links, endpoint) {
            Ok(()) => {
                if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == endpoint) {
                    entry.backoff = backoff;
                    entry.last_reset = Some(now);
                    entry.deferred = false;
                }
                self.counters.bump(|c| &mut c.resets);
            }
            Err(error) => {
                let busy = matches!(error, EndpointError::Agent(AgentError::Busy(_)));
                let entry = self.entries.iter_mut().find(|entry| entry.id == endpoint);
                match (standing, entry) {
                    // A standing one the command ring was too full for is
                    // counted once and tried again an interval on.
                    (Some(epoch), Some(entry)) if busy => {
                        if entry.refused_at.replace(now).is_none() {
                            self.counters.bump(|c| &mut c.resets_refused);
                        }
                        entry.waiting = Some(epoch);
                    }
                    // Any other error (the agent gone, a broken invariant)
                    // drops it, counted; a refusal already counted while it
                    // stood is not counted again.
                    (Some(_), entry) => {
                        let counted = entry.is_some_and(|entry| {
                            entry.waiting = None;
                            entry.refused_at.take().is_some()
                        });
                        if !counted {
                            self.counters.bump(|c| &mut c.resets_refused);
                        }
                        self.counters.bump(|c| &mut c.standing_dropped);
                    }
                    // An ordinary one is counted, and leaves a kept standing
                    // request as it is; its owner asks again.
                    (None, entry) => {
                        if busy && let Some(entry) = entry {
                            entry.reset_refused = true;
                        }
                        self.counters.bump(|c| &mut c.resets_refused);
                    }
                }
            }
        }
    }

    /// The report of a failed half, if `event` is one and its agent still
    /// worked with the half: one of an endpoint being reset or retired is on
    /// its way back.
    fn half_failed<T: StreamTerms>(&self, event: &AgentEvent<B, T>) -> Option<EndpointEvent> {
        let AgentEvent::HalfFailed {
            agent,
            endpoint,
            epoch,
            failure,
        } = *event
        else {
            return None;
        };
        let entry = self.entries.iter().find(|entry| {
            entry.id == endpoint
                && entry.capabilities.epoch == epoch
                && matches!(entry.state, State::Active | State::Attaching { .. })
        })?;
        Some(EndpointEvent::HalfFailed {
            endpoint,
            agent,
            local: entry.local,
            failure,
        })
    }

    /// Once an agent has failed: reads what both have posted and gives the
    /// failed halves to `on_event` (karyos#1585). Answers about endpoints go
    /// into the table, for [`Endpoints::reclaim`] to find the halves in them;
    /// all else is dropped, as at the stop. Nothing is reset and no entry goes
    /// on. It allocates nothing.
    pub(crate) fn read_failed_halves<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        mut on_event: impl FnMut(EndpointEvent),
    ) {
        for link in [&links.sender, &links.receiver] {
            while let Some(event) = link.take_event() {
                if let Some(failed) = self.half_failed(&event) {
                    on_event(failed);
                } else {
                    let _ = self.answer(event);
                }
            }
        }
    }

    /// Applies one agent answer; returns events that are not about an
    /// endpoint of this table.
    fn answer<T: StreamTerms>(&mut self, event: AgentEvent<B, T>) -> Option<AgentEvent<B, T>> {
        let (endpoint, agent) = match &event {
            AgentEvent::Attached { agent, endpoint }
            | AgentEvent::Refused {
                agent, endpoint, ..
            }
            | AgentEvent::Detached {
                agent, endpoint, ..
            } => (*endpoint, *agent),
            AgentEvent::Pong { .. }
            | AgentEvent::ControlPathsLost { .. }
            | AgentEvent::Stopped { .. }
            | AgentEvent::PublicationAdded { .. }
            | AgentEvent::PublicationRefused { .. }
            | AgentEvent::PublicationRemoved { .. }
            | AgentEvent::PublicationDraining { .. }
            | AgentEvent::SenderSessionDrained { .. }
            | AgentEvent::SenderAbortEnded { .. }
            | AgentEvent::ReceiverAbortApplied { .. }
            | AgentEvent::ScheduleViolated { .. }
            | AgentEvent::DeadlineMissed { .. }
            | AgentEvent::EtfLateDropReport { .. }
            | AgentEvent::DestinationRemoved { .. }
            | AgentEvent::PublicationLimit { .. }
            | AgentEvent::DestinationChanged { .. }
            | AgentEvent::Configured { .. }
            | AgentEvent::NetworkTraceSet { .. }
            | AgentEvent::NetworkJournalOpened { .. }
            | AgentEvent::NetworkJournalRefused { .. }
            | AgentEvent::NetworkJournalClosed { .. }
            | AgentEvent::Unsupported { .. }
            | AgentEvent::HalfFailed { .. }
            | AgentEvent::ResetRequested { .. } => return Some(event),
        };
        let Ok(index) = self.index(endpoint) else {
            // An answer for an endpoint already gone: dropped (a half in
            // it closes its descriptor).
            return None;
        };
        let entry = self.entries.get_mut(index)?;
        match (event, &mut entry.state) {
            (
                AgentEvent::Attached { .. },
                State::Attaching {
                    sender, receiver, ..
                },
            ) => {
                *match agent {
                    AgentKind::Sender => sender,
                    AgentKind::Receiver => receiver,
                } = Answer::Attached;
            }
            (AgentEvent::Refused { error, .. }, State::Attaching { .. }) => {
                // The agent dropped the seat; the other half is brought back
                // and closed.
                let (sender, receiver) = match agent {
                    AgentKind::Sender => (Fate::Done, Fate::Out),
                    AgentKind::Receiver => (Fate::Out, Fate::Done),
                };
                entry.state = State::Failing {
                    error: error.map_or(EndpointError::Refused(agent), EndpointError::Open),
                    sender,
                    receiver,
                    called: Called::default(),
                    lost: false,
                };
            }
            (
                event,
                State::Failing {
                    sender,
                    receiver,
                    called,
                    lost,
                    ..
                },
            ) => {
                // The agent works: it gets the whole bound for the call, which
                // is in the ring behind its `Attach`. Only its half is out.
                if matches!(event, AgentEvent::Attached { .. }) {
                    *called = Called::default();
                }
                // Any half in the answer is dropped here, closing it.
                if matches!(
                    event,
                    AgentEvent::Refused { .. } | AgentEvent::Detached { .. }
                ) {
                    let fate = match agent {
                        AgentKind::Sender => sender,
                        AgentKind::Receiver => receiver,
                    };
                    let missing = matches!(event, AgentEvent::Detached { half: None, .. });
                    *lost |= missing && *fate != Fate::Done;
                    *fate = Fate::Done;
                }
            }
            (
                AgentEvent::Detached { half, .. },
                State::Detaching {
                    tx,
                    rx,
                    sender,
                    receiver,
                    ..
                },
            ) => {
                match half {
                    Some(HalfBack::Tx(back)) => *tx = Some(back),
                    Some(HalfBack::Rx(back)) => *rx = Some(back),
                    None => {}
                }
                match agent {
                    AgentKind::Sender => *sender = true,
                    AgentKind::Receiver => *receiver = true,
                }
            }
            // An answer that does not fit the entry's state: dropped.
            _ => {}
        }
        None
    }

    /// The entry whose reopen this poll tries again: of those whose pause is
    /// over at `now` the one that has been due longest ([`Wait::rank`]).
    /// Each other one gets at most one try before it, also one that starts
    /// to wait later.
    fn next_reopen(&self, now: u64) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| match &entry.state {
                State::Reopening { wait, .. } if elapsed(wait.tried, now, wait.pause) => {
                    Some((wait.rank(now), index))
                }
                _ => None,
            })
            .min()
            .map(|(_, index)| index)
    }

    /// Advances one entry whose answers are in: reports an attachment,
    /// finishes a hand back, tries a reopen again if it is its `turn`,
    /// attaches a reopened endpoint or settles a failure.
    fn advance<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        index: usize,
        now: u64,
        turn: Option<usize>,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        let id = entry.id;
        match &mut entry.state {
            State::Attaching {
                sender: Answer::Attached,
                receiver: Answer::Attached,
                reopen,
            } => {
                let event = match reopen {
                    None => EndpointEvent::Opened(id),
                    Some(returned) => EndpointEvent::Reopened {
                        endpoint: id,
                        returned: *returned,
                    },
                };
                entry.state = State::Active;
                entry.wanted = [Called::default(); 2];
                on_event(event);
            }
            State::Detaching {
                sender: true,
                receiver: true,
                ..
            } => self.finish(index, now, on_event),
            State::Detaching { sender, called, .. } => {
                if let Some(bound) = self.detach_bound
                    && called.expired(now, bound)
                {
                    let agent = if *sender {
                        AgentKind::Receiver
                    } else {
                        AgentKind::Sender
                    };
                    self.give_up(
                        index,
                        now,
                        EndpointError::DetachBound { agent, bound },
                        on_event,
                    );
                }
            }
            State::Draining { .. } => self.drain_entry(index, now, on_event),
            State::Reopening { .. } if turn == Some(index) => {
                if let State::Reopening { returned, wait } =
                    std::mem::replace(&mut entry.state, State::Active)
                {
                    self.reopen(index, returned, Some(wait), now, on_event);
                }
            }
            State::Reopened { .. } => self.attach_reopened(links, index, now, on_event),
            State::Failing {
                error,
                sender,
                receiver,
                called,
                lost,
            } => {
                for (agent, fate) in [
                    (AgentKind::Sender, &mut *sender),
                    (AgentKind::Receiver, &mut *receiver),
                ] {
                    if *fate != Fate::Out {
                        continue;
                    }
                    let link = link_of(links, agent);
                    // No room yet: tried again on the next poll.
                    let Ok(prepared) = link.prepare() else {
                        called.no_room(link.commands_taken());
                        continue;
                    };
                    *fate = match link.commit(prepared, |reply| AgentCommand::Detach {
                        reply,
                        endpoint: id,
                    }) {
                        // An `Attach` without an answer is before it in the
                        // ring. The room shows that the agent works, so it gets
                        // the whole bound for the call.
                        Ok(()) => {
                            *called = Called::default();
                            Fate::Detaching
                        }
                        // The agent is gone: its half comes back at reclaim.
                        Err(_) => {
                            *lost = true;
                            Fate::Done
                        }
                    };
                }
                let fates = [*sender, *receiver];
                if fates == [Fate::Done; 2] {
                    let (error, lost) = (error.clone(), *lost);
                    if lost {
                        self.fail(index, id, error, on_event);
                    } else {
                        self.fail_whole(index, id, error, on_event);
                    }
                } else if let Some(bound) = self.detach_bound
                    && called.expired(now, bound)
                {
                    // Why it failed first says more than the late half, which
                    // is reported beside it.
                    let error = error.clone();
                    let agent = if fates[0] == Fate::Done {
                        AgentKind::Receiver
                    } else {
                        AgentKind::Sender
                    };
                    for (agent, fate) in [AgentKind::Sender, AgentKind::Receiver]
                        .into_iter()
                        .zip(fates)
                    {
                        if fate == Fate::Out {
                            self.uncalled.push((id, agent));
                        }
                    }
                    on_event(EndpointEvent::HalfOverdue {
                        endpoint: id,
                        agent,
                        bound,
                    });
                    self.give_up(index, now, error, on_event);
                }
            }
            State::Attaching { .. } | State::Active => {
                self.await_agent(links, index, now, on_event);
            }
            State::Reopening { .. } => {}
        }
    }

    /// Fails an entry that has to come back, but that an agent keeps from it for
    /// the bound: its command ring has no room, or it does not answer its
    /// `Attach`. An entry that is only slow to open has no bound.
    fn await_agent<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        index: usize,
        now: u64,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let (Some(bound), Some(entry)) = (self.detach_bound, self.entries.get_mut(index)) else {
            return;
        };
        let retire = std::mem::take(&mut entry.retire_refused);
        // Within its interval a reset waits for the clock, not for an agent.
        let reset = entry.reset_refused
            || entry.waiting.is_some()
                && entry
                    .last_reset
                    .is_none_or(|at| elapsed(at, now, entry.backoff));
        let full = |agent| matches!(link_of(links, agent).prepare(), Err(AgentError::Busy(_)));
        let agents = [AgentKind::Sender, AgentKind::Receiver];
        let keeps = match &entry.state {
            _ if !(retire || reset) => [false; 2],
            State::Attaching {
                sender, receiver, ..
            } => [sender, receiver].map(|answer| matches!(answer, Answer::Pending)),
            State::Active | State::Reopened { .. } => agents.map(full),
            _ => [false; 2],
        };
        entry.reset_refused &= keeps != [false; 2];
        let attaching = matches!(entry.state, State::Attaching { .. });
        // Each agent has its own count, which ends when it answers or makes room,
        // and starts again when it took a command although its ring is full: it
        // works then, and the other one may only now be late.
        let mut late = None;
        for ((agent, keeps), wanted) in agents.into_iter().zip(keeps).zip(&mut entry.wanted) {
            if !keeps {
                *wanted = Called::default();
                continue;
            }
            // An agent that only owes its answer has no such sign: it can serve
            // others while the seat does not open.
            if !attaching {
                wanted.no_room(link_of(links, agent).commands_taken());
            }
            if wanted.expired(now, bound) {
                late = late.or(Some(agent));
            }
        }
        let Some(agent) = late else {
            return;
        };
        // The seats of a reopened one are still here and go with it.
        if !matches!(entry.state, State::Reopened { .. }) {
            let id = entry.id;
            self.uncalled
                .extend([(id, AgentKind::Sender), (id, AgentKind::Receiver)]);
        }
        let error = EndpointError::DetachBound { agent, bound };
        self.give_up(index, now, error, on_event);
    }

    /// Calls back the halves of endpoints that are gone, where there is room.
    fn call_back_gone<T: StreamTerms>(&mut self, links: &AgentLinks<B, T>) {
        self.uncalled.retain(|&(endpoint, agent)| {
            let link = link_of(links, agent);
            let Ok(prepared) = link.prepare() else {
                return true;
            };
            // An agent that is gone gives its halves back at the stop.
            let _ = link.commit(prepared, |reply| AgentCommand::Detach { reply, endpoint });
            false
        });
    }

    /// Both halves are back: joins them and begins the reset or the
    /// retirement.
    fn finish(&mut self, index: usize, now: u64, on_event: &mut impl FnMut(EndpointEvent)) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        let State::Detaching {
            purpose, tx, rx, ..
        } = std::mem::replace(&mut entry.state, State::Active)
        else {
            return;
        };
        let id = entry.id;
        let (Some(tx), Some(rx)) = (tx, rx) else {
            // What came back is dropped, closing it.
            self.fail(index, id, EndpointError::HalfMissing, on_event);
            return;
        };
        if let Err(error) = self.backend.join(&mut entry.endpoint, tx, rx) {
            self.fail_whole(index, id, EndpointError::Join(error), on_event);
            return;
        }
        entry.state = State::Draining {
            purpose,
            returned: 0,
        };
        self.drain_entry(index, now, on_event);
    }

    /// Goes on with the reset or the retirement of a joined entry. Once it is
    /// done the endpoint reopens, or its entry leaves the table.
    fn drain_entry(&mut self, index: usize, now: u64, on_event: &mut impl FnMut(EndpointEvent)) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        let keeps = entry.keeps();
        let State::Draining { purpose, returned } = &mut entry.state else {
            return;
        };
        let (id, purpose) = (entry.id, *purpose);
        #[cfg(test)]
        let bound = entry.local;
        let drained = drain(&mut self.report, id, returned, on_event, |report| {
            step(&mut self.backend, &mut entry.endpoint, purpose, report)
        });
        let returned = *returned;
        match (purpose, drained) {
            (_, Ok(false)) => {}
            (Purpose::Reset, Ok(true)) => {
                // Before the reopen, which can wait or fail.
                entry.ended.reset(entry.capabilities.epoch);
                #[cfg(test)]
                self.occupy(bound);
                self.reopen(index, returned, None, now, on_event);
            }
            (Purpose::Reset, Err(error)) => self.fail_whole(index, id, error, on_event),
            (Purpose::Retire, drained) => {
                let ended = entry.ended.clone();
                // Its socket closes here, whatever the drain answered.
                drop(self.entries.swap_remove(index));
                ended.gone();
                self.vacate(keeps, now);
                on_event(match drained {
                    Ok(_) => EndpointEvent::Retired {
                        endpoint: id,
                        returned,
                    },
                    Err(error) => EndpointEvent::Failed {
                        endpoint: id,
                        error,
                    },
                });
            }
        }
    }

    /// Reopens the reset endpoint of the entry at `index`. While its own
    /// address is in use the entry waits, unless it may move; `waited` is the
    /// wait so far. So does a path of a channel whose interface is gone. Any other error
    /// is final.
    fn reopen(
        &mut self,
        index: usize,
        returned: u32,
        waited: Option<Wait>,
        now: u64,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        let id = entry.id;
        // A reset reopens at the address the endpoint actually bound (a
        // port 0 bind resolved by the kernel): receivers bind on the source
        // address (ACS 15721). Only a movable one (a port 0 publisher)
        // takes a new port, and only when its own was taken.
        let bound = entry.local;
        let mut request = entry.request;
        request.local = keep_scope(bound, entry.request.local);
        let movable = entry.movable && !entry.pinned;
        let mut moved = false;
        let reopened = match self.backend.reopen(&mut entry.endpoint, &request) {
            // Another socket took the port while it was closed: a port 0
            // publisher binds a new one.
            Err(error) if movable && error.address_in_use() => {
                moved = true;
                request.local.set_port(0);
                #[cfg(test)]
                request.local.set_port(self.next_port);
                self.backend.reopen(&mut entry.endpoint, &request)
            }
            Err(error) if error.address_in_use() => {
                let wait = Wait::in_use(waited, now);
                if waited.is_none_or(|before| before.away != wait.away) {
                    self.counters.bump(|c| &mut c.reopens_waited);
                }
                // Only a try that failed at the bound or after it ends the
                // wait, however long the driver was not polled before.
                if wait.waited >= REOPEN_BOUND {
                    let error = EndpointError::StillInUse {
                        error,
                        waited_ns: wait.waited,
                    };
                    self.fail(index, id, error, on_event);
                } else {
                    entry.state = State::Reopening { returned, wait };
                }
                return;
            }
            Err(error)
                if entry.returns
                    && interface_gone(&error, waited.is_some_and(|held| held.away.is_some())) =>
            {
                let wait = Wait::away(Away::InterfaceGone, waited, now);
                entry.state = State::Reopening { returned, wait };
                return;
            }
            reopened => reopened,
        };
        match reopened {
            Ok(seats) if seats.capabilities.local == bound || moved => {
                let to = seats.capabilities.local;
                entry.local = to;
                entry.capabilities = seats.capabilities;
                entry.state = State::Reopened {
                    tx: seats.tx,
                    rx: seats.rx,
                    returned,
                };
                if moved {
                    self.counters.bump(|c| &mut c.ports_moved);
                    on_event(EndpointEvent::Moved {
                        endpoint: id,
                        from: bound,
                        to,
                    });
                }
            }
            // The seats are dropped with the endpoint, never opened.
            Ok(seats) => {
                let error = EndpointError::AddressChanged {
                    expected: bound,
                    found: seats.capabilities.local,
                };
                self.fail(index, id, error, on_event);
            }
            Err(error) => {
                self.count_missing(&error);
                self.fail(index, id, EndpointError::Open(error), on_event);
            }
        }
    }

    /// Removes the entry at `index`, a half of which did not come back in time,
    /// as failed. What the half gives back later finds no entry and is
    /// dropped. Its address can be in use until then, so a new endpoint there
    /// may succeed a little later ([`Endpoints::vacated`]).
    fn give_up(
        &mut self,
        index: usize,
        now: u64,
        error: EndpointError,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let Some(entry) = self.entries.get(index) else {
            return;
        };
        let (id, keeps) = (entry.id, entry.keeps());
        self.fail(index, id, error, on_event);
        self.vacate(keeps, now);
    }

    /// Removes the entry at `index`, which waits for no half, as failed.
    fn fail(
        &mut self,
        index: usize,
        id: EndpointId,
        error: EndpointError,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        self.entries.swap_remove(index);
        on_event(EndpointEvent::Failed {
            endpoint: id,
            error,
        });
    }

    /// [`Endpoints::fail`] for an entry both of whose halves came back or were never
    /// opened: with the endpoint dropped as well, the backend submits nothing of it
    /// any more ([`Backend`]). A half that is still out can go on, so an entry with
    /// one proves nothing.
    fn fail_whole(
        &mut self,
        index: usize,
        id: EndpointId,
        error: EndpointError,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let ended = self.entries.get(index).map(|entry| entry.ended.clone());
        self.fail(index, id, error, on_event);
        if let Some(ended) = ended {
            ended.gone();
        }
    }

    /// Tests: takes the address `bound` of an endpoint just closed, with
    /// [`Endpoints::occupy_on_reset`]. A child process that another test
    /// starts can hold it a moment longer (karyos#1573).
    #[cfg(test)]
    fn occupy(&mut self, bound: std::net::SocketAddr) {
        if !self.occupy_on_reset {
            return;
        }
        for _ in 0..1000 {
            if let Ok(socket) = std::net::UdpSocket::bind(bound) {
                self.occupied.push(socket);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Attaches the halves of a reset endpoint once both rings have room.
    fn attach_reopened<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        index: usize,
        now: u64,
        on_event: &mut impl FnMut(EndpointEvent),
    ) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        if !matches!(entry.state, State::Reopened { .. }) {
            return;
        }
        let (Ok(to_sender), Ok(to_receiver)) = (links.sender.prepare(), links.receiver.prepare())
        else {
            self.await_agent(links, index, now, on_event);
            return;
        };
        let State::Reopened { tx, rx, returned } =
            std::mem::replace(&mut entry.state, State::Active)
        else {
            return;
        };
        // Both agents made room, so the wait for their answers is a new one.
        entry.wanted = [Called::default(); 2];
        let (id, control_group) = (entry.id, entry.control_group);
        if let Err(error) = links
            .sender
            .commit(to_sender, |reply| AgentCommand::Attach {
                reply,
                endpoint: id,
                seat: HalfSeat::Tx(tx),
                control_group,
            })
        {
            // Nothing posted: the seats are dropped, closing them.
            drop(rx);
            self.entries.swap_remove(index);
            on_event(EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::Agent(error),
            });
            return;
        }
        entry.state = match links
            .receiver
            .commit(to_receiver, |reply| AgentCommand::Attach {
                reply,
                endpoint: id,
                seat: HalfSeat::Rx(rx),
                control_group,
            }) {
            Ok(()) => State::Attaching {
                sender: Answer::Pending,
                receiver: Answer::Pending,
                reopen: Some(returned),
            },
            Err(error) => State::Failing {
                error: EndpointError::Agent(error),
                sender: Fate::Out,
                receiver: Fate::Done,
                called: Called::default(),
                lost: false,
            },
        };
    }

    /// After a stop (DN-8): collects what the closed halves gave back, from
    /// `stopped_halves` (those that the agents held), from the answers still
    /// unread in the links and from the table; joins and retires every endpoint
    /// with both and drops the others, so every descriptor closes. An endpoint
    /// with a seat that no agent opened is dropped with that seat (ADR-0145
    /// rule 10), and one that waits to reopen is dropped at once. A retirement
    /// that has begun goes on, and a reset that has begun is finished; its
    /// endpoint is then dropped and does not count as retired.
    ///
    /// The agents are dropped before the first retirement, so no handle of
    /// [`karyos_io::backend::driver::RxHalf::share_recv`] lives on. So is what
    /// came back too late, for an endpoint that had failed before.
    ///
    /// While a backend answers [`Progress::NotYet`] this waits: it calls
    /// [`Backend::poll`] with `clock` (driver clock, ns) and asks every endpoint
    /// that is not done, once per millisecond, until none is left. Only the
    /// bounds of the backend end that. Returned items, each failed half whose
    /// report was still unread, and each endpoint that the backend could not
    /// join or finish, are reported to `on_event`; returns how many endpoints
    /// retired cleanly.
    pub fn reclaim<T: StreamTerms>(
        &mut self,
        links: &AgentLinks<B, T>,
        mut agents: NetworkAgents<B, T>,
        stopped_halves: impl IntoIterator<Item = (EndpointId, HalfBack<B>)>,
        mut clock: impl FnMut() -> u64,
        mut on_event: impl FnMut(EndpointEvent),
    ) -> usize {
        agents.sender.drop_unread();
        agents.receiver.drop_unread();
        let mut txs = Vec::with_capacity(self.entries.len());
        let mut rxs = Vec::with_capacity(self.entries.len());
        let mut collect = |id, back| match back {
            HalfBack::Tx(tx) => txs.push((id, tx)),
            HalfBack::Rx(rx) => rxs.push((id, rx)),
        };
        for (id, back) in stopped_halves {
            collect(id, back);
        }
        for link in [&links.sender, &links.receiver] {
            while let Some(event) = link.take_event() {
                if let Some(failed) = self.half_failed(&event) {
                    on_event(failed);
                }
                if let AgentEvent::Detached {
                    endpoint,
                    half: Some(back),
                    ..
                } = event
                {
                    collect(endpoint, back);
                }
            }
        }
        // The receive shards end here with their handles, also those of an
        // agent that failed: a backend can wait for them to retire. A panic
        // there must not keep the endpoints from closing; the panic hook has
        // reported it.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(agents)));
        // The joined ones, with what is left to do.
        let mut open = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            let Entry {
                id,
                mut endpoint,
                state,
                ended,
                capabilities,
                ..
            } = entry;
            let proof = (ended, capabilities.epoch);
            // One waiting to reopen has no socket and nothing pending.
            let (tx, rx) = match state {
                State::Detaching { tx, rx, .. } => (tx, rx),
                State::Draining { purpose, .. } => {
                    open.push((id, endpoint, purpose, proof));
                    continue;
                }
                // Nobody else had its seats, and nobody opened them.
                State::Reopened { tx, rx, .. } => {
                    drop((tx, rx, endpoint));
                    proof.0.gone();
                    continue;
                }
                // A posted seat can have been opened, so its absence proves nothing.
                State::Attaching { .. }
                | State::Active
                | State::Failing { .. }
                | State::Reopening { .. } => (None, None),
            };
            let (Some(tx), Some(rx)) = (
                tx.or_else(|| take_of(&mut txs, id)),
                rx.or_else(|| take_of(&mut rxs, id)),
            ) else {
                continue;
            };
            match self.backend.join(&mut endpoint, tx, rx) {
                Ok(()) => open.push((id, endpoint, Purpose::Retire, proof)),
                Err(error) => {
                    drop(endpoint);
                    proof.0.gone();
                    self.counters.bump(|c| &mut c.failed);
                    on_event(EndpointEvent::Failed {
                        endpoint: id,
                        error: EndpointError::Join(error),
                    });
                }
            }
        }
        // What is left belongs to no endpoint that goes on: it closes now, not
        // after the last round.
        drop((txs, rxs));
        // At most one per entry: no overflow.
        let mut retired = 0usize;
        // Those that did not finish. They are joined, so their drop ends them.
        let mut failed = Vec::with_capacity(open.len());
        while !open.is_empty() {
            // The answer no longer counts.
            let _ = self.backend.poll(clock());
            open.retain_mut(|(id, endpoint, purpose, (ended, epoch))| {
                let drained = drain(&mut self.report, *id, &mut 0, &mut on_event, |report| {
                    step(&mut self.backend, endpoint, *purpose, report)
                });
                match drained {
                    Ok(done) => {
                        match purpose {
                            Purpose::Retire if done => {
                                ended.gone();
                                retired += 1;
                            }
                            Purpose::Reset if done => ended.reset(*epoch),
                            _ => {}
                        }
                        !done
                    }
                    Err(error) => {
                        failed.push(ended.clone());
                        self.counters.bump(|c| &mut c.failed);
                        on_event(EndpointEvent::Failed {
                            endpoint: *id,
                            error,
                        });
                        false
                    }
                }
            });
            failed.drain(..).for_each(|ended: EndedBefore| ended.gone());
            if !open.is_empty() {
                std::thread::sleep(STOP_PAUSE);
            }
        }
        retired
    }
}

/// One call of the reset or the retirement of a joined endpoint.
fn step<B: Backend>(
    backend: &mut B,
    endpoint: &mut B::Endpoint,
    purpose: Purpose,
    report: &mut TxReport,
) -> Result<Progress, OpenError> {
    match purpose {
        Purpose::Reset => backend.reset(endpoint, report),
        Purpose::Retire => backend.retire(endpoint, report),
    }
}

/// Calls `step`, a reset or a retirement, until it is done (`true`) or answers
/// [`Progress::NotYet`] (`false`). Each returned item is reported and counted
/// in `returned`.
fn drain(
    report: &mut TxReport,
    id: EndpointId,
    returned: &mut u32,
    on_event: &mut impl FnMut(EndpointEvent),
    mut step: impl FnMut(&mut TxReport) -> Result<Progress, OpenError>,
) -> Result<bool, EndpointError> {
    for _ in 0..MAX_DRAIN_CALLS {
        let progress = step(report);
        // Whatever the answer, so that nothing reported is lost.
        let mut counted = Some(*returned);
        while let Some(entry) = report.pop_front() {
            on_event(EndpointEvent::Returned {
                endpoint: id,
                entry,
            });
            counted = counted.and_then(|count| count.checked_add(1));
        }
        *returned = counted.ok_or(EndpointError::Endless)?;
        match progress {
            Ok(Progress::More) => {}
            Ok(Progress::Done) => return Ok(true),
            Ok(Progress::NotYet) => return Ok(false),
            Err(error) => return Err(EndpointError::Drain(error)),
        }
    }
    Err(EndpointError::Endless)
}

/// Whether both are multicast, on interfaces that are named and differ. The
/// unspecified address and index 0 leave the choice to the system, and an
/// address and an index can name one interface: neither is told apart.
///
/// It matters only over a backend with isolated paths. On the portable sockets
/// a group port has one receiver for each host: an add on another interface
/// waits as any other one, and once the first endpoint is in service again it
/// fails for good.
fn on_two_interfaces(one: Option<MulticastConfig>, other: Option<MulticastConfig>) -> bool {
    match (one.map(|c| c.interface), other.map(|c| c.interface)) {
        (Some(InterfaceSel::Address(one)), Some(InterfaceSel::Address(other))) => {
            one != other && !one.is_unspecified() && !other.is_unspecified()
        }
        (Some(InterfaceSel::Index(one)), Some(InterfaceSel::Index(other))) => {
            one != other && one != 0 && other != 0
        }
        _ => false,
    }
}

/// What an open of the backend returns.
type Opened<B> = Result<(<B as Backend>::Endpoint, Seats<B>), OpenError>;

/// `request`, of the endpoint of a NAK control group, bound to its group instead
/// of the unspecified address. Linux gives a unicast datagram to only one of the
/// sockets that share a port. A control group endpoint reads only NAKs to its
/// group, so the replies to an image of the same port would be lost there. Bound
/// to the group it gets none. `None` where the bind stays as it is.
fn group_bind(request: &EndpointRequest) -> Option<EndpointRequest> {
    let group = request.multicast?.group;
    let plain = cfg!(target_os = "linux") && request.local.ip().is_unspecified();
    (plain && group.is_ipv4() && request.local.is_ipv4()).then(|| {
        let mut at_group = *request;
        at_group.local.set_ip(group);
        at_group
    })
}

/// `bound` with the scope ID of `asked`, also if that is 0: the scope names the
/// interface of the endpoint, or leaves it open. A backend can report the address
/// without it, as Linux does for a global one, or with the interface it chose.
fn keep_scope(
    mut bound: std::net::SocketAddr,
    asked: std::net::SocketAddr,
) -> std::net::SocketAddr {
    if let (std::net::SocketAddr::V6(bound), std::net::SocketAddr::V6(asked)) = (&mut bound, asked)
    {
        bound.set_scope_id(asked.scope_id());
    }
    bound
}

/// Takes what the half of `endpoint` gave back out of `backs`.
fn take_of<K>(backs: &mut Vec<(EndpointId, K)>, endpoint: EndpointId) -> Option<K> {
    let index = backs.iter().position(|(id, _)| *id == endpoint)?;
    Some(backs.swap_remove(index).1)
}

#[cfg(test)]
mod tests;

/// Whether `backoff` has elapsed since `at` by `now`. A clock behind `at`
/// (stepped back) counts as elapsed: waiting for it to catch up would break
/// the interval's bound.
fn elapsed(at: u64, now: u64, backoff: u64) -> bool {
    now < at || age_ns(now, at) >= backoff
}
