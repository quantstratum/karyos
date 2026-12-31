// SPDX-License-Identifier: Apache-2.0

//! What the driver asks of a backend beyond the data calls of [`TxBackend`]
//! and [`RxBackend`] (`quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`;
//! karyos#1566).
//!
//! The traits stand in this crate so that a backend in another crate does
//! not depend on the driver. A [`Backend`] opens endpoints on the
//! conductor's thread and gives a [`Seat`] for each half. A seat travels to
//! the agent that will hold the half and opens it there, so a half need not
//! be `Send`: [`TxHalf`] and [`RxHalf`] are the halves as the agents use
//! them. A driver is made over one [`Backend`], and over the sockets one when
//! it names none.
//!
//! **What can grow.** The enums and structs of the contract that are
//! `#[non_exhaustive]` can get new values and fields that a backend need not
//! know: what it reports of its capabilities, observations and drops, what the
//! driver asks of an endpoint or a queue, and the reasons and errors for which
//! the driver has a common answer. Other ones are closed on purpose, because a
//! new value changes what the driver or the backend has to do next. So it is with
//! [`Progress`], [`GateDecision`](super::GateDecision) and
//! [`TxItemOutcome`](super::TxItemOutcome), and also with
//! [`FlushStop`](super::FlushStop), [`PendingCause`](super::PendingCause),
//! [`RxStop`](super::RxStop) and [`Release`](super::Release), although the
//! driver does not name every value of these.
//!
//! [`RxOutcome`](super::RxOutcome), [`FlushOutcome`](super::FlushOutcome),
//! [`CompletionOutcome`](super::CompletionOutcome), [`CancelOutcome`] and
//! [`Spent`](super::Spent) are closed too. They are the account of a call, and a
//! backend has to give each number: with a constructor it could leave a new one
//! unset without noticing.
//!
//! What one side writes and the other has to act on is closed for the same reason:
//! [`FlushRequest`](super::FlushRequest), [`Commit`](super::Commit),
//! [`Exposure`](super::Exposure), [`Handoff`](super::Handoff), [`Seats`],
//! [`TxEntry`](super::TxEntry) and [`TxEvent`](super::TxEvent). A new field or
//! value there would be one that the other side passes over in silence. So are
//! [`CommitRejected`](super::CommitRejected),
//! [`BorrowRejected`](super::BorrowRejected) and
//! [`RecvResult`](crate::sockets::ops::RecvResult).
//!
//! Most types are `Copy`, among them the capability snapshot, the requests and the
//! errors, and to take that away is a new major. So none of them gets a field that
//! owns memory, such as a `String` or a `Vec`: what needs one comes with a new
//! method that has a default.
//!
//! **Where the items stand.** Most are here and in [`backend`](super). Some that
//! the signatures lead to are elsewhere, and their paths belong to the contract too:
//! [`MulticastConfig`] and [`EtfDrainError`] in
//! [`sockets::endpoint`](crate::sockets::endpoint), [`ErrEntry`] and
//! [`TxtimeCode`](crate::sockets::errqueue::TxtimeCode) in
//! [`sockets::errqueue`](crate::sockets::errqueue), [`Errno`], [`SharedRecv`] and
//! `RecvResult` in [`sockets::ops`](crate::sockets::ops), and
//! [`ReadLease`](karyos_sys::log_buffer::ReadLease) and
//! [`LeaseCopyError`](karyos_sys::log_buffer::LeaseCopyError) in `karyos_sys`. The
//! rest of those modules is no part of it.
//!
//! **The version.** The contract has a version of its own, [`SERVED_CONTRACT`]
//! ([`ContractVersion`] says what raises it). A backend names the one it is
//! written for in [`Backend::CONTRACT`], and a driver over a backend that does
//! not fit does not build.
//!
//! **The promise.** Over the releases of this crate that serve the same major, a
//! backend that keeps the rules still builds and still works, without a change of
//! its sources (ADR-0147 rule 6). [`SERVED_CONTRACT_RELEASED`] says whether the served
//! version is released: only a released one promises this. A release can bring a
//! new major, also while the crates are alpha, and its changelog says what a
//! backend must change. The version of this crate is another one and says nothing
//! of the contract. The driver, the daemon and how a binary makes them have no
//! such promise.

mod boxed;
mod capabilities;
mod contract;
mod counters;

use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32};
use std::time::Duration;

pub use capabilities::{
    BufferSize, CapabilitySet, CapabilitySnapshot, ClockInfo, CopyMode, InterfaceSel, Membership,
    ObservationPoints, Platform, QueueAssignment,
};
pub use contract::{ContractCheck, ContractVersion, SERVED_CONTRACT, SERVED_CONTRACT_RELEASED};
pub use counters::{
    BackendCounter, BackendCounterKind, BackendCountersError, MAX_BACKEND_COUNTERS,
    check_backend_counters,
};

use super::{
    BackendFailure, CancelOutcome, InstanceId, OpenError, QueueError, RouteError, RouteId,
    RxBackend, TxBackend, TxQueueConfig, TxQueueId, TxReport,
};
use crate::sockets::endpoint::{
    DEFAULT_MAX_QUEUES, DEFAULT_MAX_ROUTES, DEFAULT_MULTICAST_TTL, DEFAULT_TX_SLOTS, EtfDrainError,
    MulticastConfig,
};
use crate::sockets::errqueue::ErrEntry;
use crate::sockets::ops::{Errno, SharedRecv};

/// A backend as the driver's conductor uses it: one value for each driver,
/// which opens, resets and retires endpoints.
///
/// **Thread.** Every method runs on the conductor's thread, and so does the
/// drop of an endpoint. None waits: [`reset`](Self::reset) and
/// [`retire`](Self::retire) answer [`Progress::NotYet`] instead. The value
/// itself is made before the driver, where it may wait.
///
/// **Order.** [`open`](Self::open) gives two seats. Once both halves were
/// closed, `join` takes what came back; then either `reset` until
/// [`Progress::Done`] and `reopen`, which gives new seats, or `retire`
/// until `Done`. A `reopen` that found its address in use may be tried
/// again, at that address or, since it was in use, at port 0.
///
/// **Failure.** After any other error of `join`, `reset`, `reopen` or
/// `retire` the driver drops the endpoint. It joins nothing when a half did
/// not come back.
///
/// **Dropping is always safe.** The driver may drop an endpoint in any
/// state, also while a half is out, and the backend while an agent still
/// runs. It may drop a seat that was not opened, or what a seat gave back,
/// on any thread. A backend keeps, and never reuses, what it cannot prove to
/// be free.
///
/// **What no longer leaves.** An item is submitted only in a
/// [`flush`](TxBackend::flush), after its gate check, and one that stayed pending
/// needs another flush. So once the endpoint, both of its halves or their seats, and
/// what [`Seat::close`] gave back have been dropped, in any order and in any state,
/// no TX item of the endpoint is submitted any more, also none that a gate permitted
/// and that stayed pending. No report names these items. What was submitted before can
/// still leave, and keeps its storage until that is released. A handle of
/// [`RxHalf::share_recv`] submits nothing, so it may live on.
///
/// **What is free again.** An endpoint keeps its address and its share of the
/// backend from its open to its end, also during a reset. Only a reopen can find
/// that the address was lost meanwhile: a backend over sockets closes its own.
/// An endpoint has ended once the driver retired or dropped it, each of its
/// halves was closed or dropped, and each handle of [`RxHalf::share_recv`] was
/// dropped. A seat that was dropped, or that no longer opens, counts as a closed
/// half. Then:
///
/// - The address is free again, at the latest after the next
///   [`poll`](Self::poll). It does not wait for the device.
/// - The share is free again as far as the backend has evidence that the device
///   has nothing of the endpoint any more. That evidence can come in later calls,
///   also in those of other endpoints and their halves, a send of theirs
///   included. So [`open`](Self::open) can answer [`OpenError::NoCapacity`], or
///   a new endpoint begins with fewer free slots than it asked for, and gets the
///   others as it sends or as a receiver on the device takes the frames. A device
///   that frees frames only at a later send leaves it at least one. What the
///   backend never gets evidence for stays taken.
pub trait Backend: 'static {
    /// The version of the contract that the backend is written for.
    ///
    /// Write the numbers, `ContractVersion::new(1, 0)` for example, and never
    /// [`SERVED_CONTRACT`]: that one moves with the core, and the comparison
    /// then says nothing. Change them after reading what the changelog says of
    /// the new version. A backend that wraps another one takes the constant of
    /// the inner one.
    ///
    /// A build that makes a driver, or the conformance suite, over the backend
    /// fails when the core does not serve this version. `cargo check`, a
    /// library without a driver and a direct call of the traits compare
    /// nothing.
    const CONTRACT: ContractVersion;

    /// What the conductor keeps of one endpoint.
    type Endpoint: 'static;
    /// The seat of the TX half.
    type TxSeat: Seat<Half: TxHalf>;
    /// The seat of the RX half.
    type RxSeat: Seat<Half: RxHalf>;

    /// Opens an endpoint for `request`, with the identity `instance`, which
    /// the driver never gives again.
    ///
    /// [`Seats::capabilities`] name the bound address in `local`, never port
    /// 0: receivers are told of it, and the driver compares it after a
    /// [`reopen`](Self::reopen).
    ///
    /// # Errors
    ///
    /// Returns an [`OpenError`]; nothing stays open then. A request with both
    /// `multicast` and `group_tx`, or with `etf_route` and one of them, is
    /// [`OpenError::InvalidConfig`]. An address that an older half may still use is
    /// refused. An address in use is
    /// [`OpenError::Os`] with `EADDRINUSE`
    /// ([`OpenError::address_in_use`]), and nothing else is: only for that
    /// error does the driver try a reopen again or call an add retryable.
    /// Without a free queue or port the error is [`OpenError::NoCapacity`],
    /// also while another endpoint is about to give one back.
    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Self::Endpoint, Seats<Self>), OpenError>;

    /// Takes back what the two halves of the endpoint's current epoch left.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::HalvesNotJoined`] for halves of another endpoint
    /// or epoch; both are dropped.
    fn join(
        &mut self,
        endpoint: &mut Self::Endpoint,
        tx: TxBack<Self>,
        rx: RxBack<Self>,
    ) -> Result<(), OpenError>;

    /// Resets a joined endpoint, one step at a time: pending items come back
    /// in `report` with `ReturnReason::Reset`. The driver gives an empty
    /// report and empties it after every call.
    ///
    /// An item that a flush reported `Submitted`, and whose release the backend
    /// has seen by now, also after [`Seat::close`], is in no report again. That says
    /// that its storage is free, not that the datagram was sent or arrived: a
    /// cancelled or failed operation releases its storage too
    /// ([`TxItemOutcome::Submitted`](super::TxItemOutcome::Submitted)). One without
    /// that evidence comes back as
    /// [`TxItemOutcome::Unknown`](super::TxItemOutcome::Unknown) when the
    /// device under it ends with the reset. When the device goes on, for example
    /// because other endpoints use the same port, the report may leave such an
    /// item out instead: it can still leave, as from the send buffer of a
    /// socket. The driver waits for no entry of a submitted item.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::HalvesNotJoined`] before the join,
    /// [`OpenError::BoundExpired`] past the backend's own bound, or another
    /// error of the backend. The backend never answers `Done` for what is
    /// not done.
    fn reset(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError>;

    /// Opens an endpoint again after its reset, in the next epoch.
    ///
    /// The request names the address that the endpoint had. A reopen that
    /// failed because this one is in use can be called again, at the same
    /// address or at port 0, for which the backend chooses a new one. The
    /// endpoint stays joined and closed meanwhile, and the failed call takes
    /// no epoch. The driver asks for no other address, and a backend may
    /// refuse one as [`OpenError::InvalidConfig`] with the field `local`. One
    /// whose endpoints never find their own address in use need not take port 0
    /// either.
    ///
    /// The request has the `group_tx` that the endpoint had, and in `local` the
    /// scope ID that the first request had, whatever scope the backend reported with
    /// the bound address. The backend looks for the interface again and can refuse
    /// now what it took at the open.
    ///
    /// An endpoint keeps its share of the backend, such as its queues, from its
    /// open to its end, also during a reset. So a reopen does not answer
    /// [`OpenError::NoCapacity`] for what the endpoint had before.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::Retired`] when an endpoint of this backend never
    /// opens again, [`OpenError::ResetIncomplete`] before the reset is done,
    /// or the errors of [`open`](Self::open).
    fn reopen(
        &mut self,
        endpoint: &mut Self::Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError>;

    /// Retires a joined endpoint for good, one step at a time, as
    /// [`reset`](Self::reset) does, with the same rules for the report.
    ///
    /// # Errors
    ///
    /// As [`reset`](Self::reset), and [`OpenError::ResetIncomplete`] while a
    /// reset of the endpoint runs.
    fn retire(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError>;

    /// The backend's own control work, a bounded part per call: once in each
    /// duty cycle, after the endpoints' resets and retirements, and once in
    /// each round of a stop. The driver goes on with it when one of its agents
    /// has failed. `now` is the driver clock in nanoseconds; it can step back.
    /// The default has no such work.
    ///
    /// `false` says that nothing is left to serve. The driver then reports an
    /// error and enters its terminal state, in which it serves no client
    /// command. It goes on calling this method until it is closed, and the
    /// answer no longer counts.
    ///
    /// This is not where sent datagrams are completed. That is
    /// [`TxBackend::poll_completions`], a call on one open TX half on the
    /// sender's thread. This method runs on the conductor's thread, once for
    /// the whole backend: here belong bounds, the state of ports, and whether
    /// anything is left.
    #[must_use]
    fn poll(&mut self, now: u64) -> bool {
        let _ = now;
        true
    }

    /// How long the driver waits for a half that it wants back, for a reset,
    /// a retirement or because the other half failed; then the endpoint fails
    /// for good. `None`, the default, waits without a bound. The driver asks
    /// once, when it starts.
    ///
    /// This wait never fails an endpoint before the bound has passed on the driver's
    /// clock since the driver wanted the half back, and a half that arrived in time
    /// is served first. An agent that is only slow to open a seat, of an endpoint that
    /// nobody wants back, has no bound. A bound of zero suits Shared mode alone,
    /// where the agents run before the driver looks again.
    ///
    /// How the driver counts beyond that is no part of the contract, and a later
    /// release can give an agent more time. Today it adds up its clock from one
    /// duty cycle to the next, from the first one that finds the half out: a clock
    /// that steps back adds nothing, and one that jumps ahead counts. The time also
    /// counts while the agent has no room for the call, or has not opened its seat
    /// yet. It starts again when the agent has opened the seat, or, while there is
    /// no room for the call, has taken a command, also when others have filled its
    /// queue again. A reset that an agent asked for counts as wanted until no agent
    /// is in its way.
    ///
    /// After the bound the driver drops the endpoint, while its agent can still
    /// use the half or open the seat. It calls the half back as soon as it can,
    /// and drops what [`Seat::close`] gives back then. So
    /// [`open`](Self::open) refuses what the old half still uses, and what an
    /// old seat still needs unless that seat no longer opens.
    #[must_use]
    fn detach_bound(&self) -> Option<Duration> {
        None
    }

    /// Whether a datagram that arrives on the interface of one redundant
    /// path never reaches the endpoint of another. With `false`, the
    /// default, the driver refuses channels with redundant paths.
    ///
    /// `true` also says that endpoints of one multicast group and port on two
    /// interfaces can be open at the same time, as redundant paths are. So while
    /// one of them is reset, retires or fails, an add on the other interface
    /// does not wait for it. With `false` it waits.
    ///
    /// The driver asks once, when it starts: the answer does not change
    /// during the life of the value.
    ///
    /// `true` does not make the driver take the backend's word for the
    /// addresses of a channel. Before it adds one with more than one path, it asks
    /// the backend for the interfaces ([`interface_index`](Self::interface_index),
    /// [`route_interface`](Self::route_interface)) and compares them:
    ///
    /// - For a multicast channel in IPv4: no two addresses of its paths are on one
    ///   interface. The unspecified address is on the one over which a datagram to
    ///   the group leaves.
    /// - For a publication with a destination for each path: the route to each
    ///   destination leaves through the interface that has the address of its path,
    ///   and no two leave through the same. For IPv6 there is no such comparison:
    ///   on Linux such a channel is refused. The backend also has to have each
    ///   address ([`owns_address`](Self::owns_address)).
    ///
    /// On Linux an interface that is not known refuses the channel. On another
    /// system it does not: what is not known is left out of the comparison.
    ///
    /// **Since contract 1.1** these questions go to the backend. In 1.0 the driver
    /// put them to the operating system. The defaults of the three methods do so
    /// too: a backend that does not implement them, whatever its addresses, keeps
    /// what it had in 1.0. One that wants its channels admitted by its own interfaces
    /// implements all three.
    ///
    /// On every system, a backend that says `true` names the interface of an endpoint
    /// for groups in [`CapabilitySnapshot::interface`], also after a reset. That text
    /// says for which requests, what holds if the backend cannot find it, and what the
    /// driver does today with redundant paths to a group that it cannot tell apart,
    /// which is no promise. For a destination for each path there is no such
    /// comparison of open endpoints.
    #[must_use]
    fn isolates_paths(&self) -> bool {
        false
    }

    /// Whether an interface of this backend has `address`. Since contract 1.1.
    ///
    /// `false` says that none has it. A backend that cannot find out answers
    /// `true`. The driver asks when it adds a publication with a destination for each
    /// path, and refuses it on every system when no interface has one of the
    /// addresses. For another channel whose paths it refuses it can ask too, to name
    /// the address in the error. It does not ask about the unspecified address.
    ///
    /// The default asks the operating system with a bind: only the error
    /// `EADDRNOTAVAIL` is a `false`.
    #[must_use]
    fn owns_address(&self, address: std::net::IpAddr) -> bool {
        crate::sockets::ops::owns_address_with(address, std::net::UdpSocket::bind)
    }

    /// The number of the interface that has `address`. Since contract 1.1.
    ///
    /// The backend chooses the numbers: one for all addresses of an interface,
    /// another one for each other interface, and never 0. They are the same in
    /// [`route_interface`](Self::route_interface) and in
    /// [`CapabilitySnapshot::interface`]. If several interfaces have the address, the
    /// answer is the one that an endpoint there would take now. `None` says that no
    /// interface has it, or that the backend does not know which. An address can
    /// move, so the answer is for now.
    ///
    /// The driver asks when it adds a channel with redundant paths
    /// ([`isolates_paths`](Self::isolates_paths)), and for the address of an `etf`
    /// declaration: that number comes back in
    /// [`EtfQueue::interface`](super::EtfQueue::interface), and without one the
    /// declaration is refused. It does not ask about the unspecified address.
    ///
    /// The default gives the index of the operating system on Linux, and `None`
    /// elsewhere.
    #[must_use]
    fn interface_index(&self, address: std::net::IpAddr) -> Option<u32> {
        crate::sockets::path_interface::interface_index(address)
    }

    /// Whether the interface with the number `interface` still exists and has
    /// `address`, whatever others have it too; `None` if the backend cannot find out.
    /// Since contract 1.1.
    ///
    /// The numbers are those of [`interface_index`](Self::interface_index). For the
    /// unspecified address the question is only whether the interface exists.
    ///
    /// On the thread of the conductor the driver asks this about the open endpoints of the
    /// paths of a multicast channel that declares two or more, with the interface that the
    /// endpoint reported ([`CapabilitySnapshot::interface`]) and the address that the
    /// channel gives it: once a second for each, one in a duty cycle, for IPv4 alone. At
    /// [`OnInterface::No`] it resets the endpoint, whose [`reopen`](Self::reopen) then finds
    /// the interface of now, or fails until there is one. At [`OnInterface::Nowhere`] it
    /// resets nothing, and shows that the path has no address. At `None` it does nothing.
    /// So the answer must be quick, must not allocate, and must be [`OnInterface::Yes`] or
    /// `None` for the interface that a reopen takes.
    ///
    /// The default is `None`: a membership that ends with its interface then comes back
    /// only when something else resets the endpoint.
    #[must_use]
    fn on_interface(&self, interface: u32, address: std::net::IpAddr) -> Option<OnInterface> {
        let _ = (interface, address);
        None
    }

    /// Whether the interface with the number `interface` has an address for an endpoint that
    /// is opened on it and names none ([`EndpointRequest::device`] with an unspecified
    /// `local`). Since contract 1.1.
    ///
    /// The numbers are those of [`interface_index`](Self::interface_index). `Some(false)`
    /// says that such an open is refused now, `None` that the backend does not know.
    ///
    /// On the thread of the conductor the driver asks this for a path of a multicast channel
    /// that names no address: before the path is added, and while it waits for an address, at
    /// most one path in a duty cycle and each at most once in 10 ms, less often the longer it
    /// waits. So the answer must be quick and must not allocate. At `None` the driver finds
    /// out by the open, if its endpoint table has a place for one.
    ///
    /// The default is `None`.
    #[must_use]
    fn has_address(&self, interface: u32) -> Option<bool> {
        let _ = interface;
        None
    }

    /// The number of the interface over which a datagram to `target`, an address or a
    /// group, leaves now if nothing else chooses one. Since contract 1.1.
    ///
    /// The numbers are those of [`interface_index`](Self::interface_index). `None`
    /// says that there is no route, or that the backend does not know it. Today the
    /// driver asks for IPv4 alone, when it adds a channel with redundant paths
    /// ([`isolates_paths`](Self::isolates_paths)).
    ///
    /// The default reads the main routing table on Linux, for IPv4, and gives `None`
    /// elsewhere.
    #[must_use]
    fn route_interface(&self, target: std::net::IpAddr) -> Option<u32> {
        crate::sockets::path_interface::route_interface(target)
    }

    /// Whether this backend can open an endpoint for the `etf` route
    /// ([`EndpointRequest::etf_route`]). Since contract 1.1.
    ///
    /// With `false` the driver refuses a publication with that route before it opens
    /// anything. `true` is no promise that an open succeeds: a backend that does not
    /// serve the route refuses the request, as in contract 1.0.
    ///
    /// The default is `true` on Linux and `false` elsewhere, which is what the driver
    /// took for every backend in 1.0.
    #[must_use]
    fn etf_supported(&self) -> bool {
        cfg!(target_os = "linux")
    }

    /// Whether the driver can bound when the halves expose a datagram, which a
    /// managed guard needs (ADR-0128, ADR-0149). With `false`, the default, the
    /// driver refuses each network publication that names a managed guard. Local
    /// guards, and a managed guard over local streams alone, do not need it.
    ///
    /// On a host that is not Linux the driver refuses such a publication whatever
    /// the backend answers: its gate has no clock there yet and would never permit
    /// a send. A backend may answer `true` there all the same. A later release can
    /// then serve it.
    ///
    /// `true` promises, for every route on which a TX half can send, also after
    /// a reopen:
    ///
    /// - The half calls [`SenderGate::handed_over`](super::SenderGate::handed_over)
    ///   once for each permitted flush that exposes anything, also in part or with
    ///   an error, before the flush returns.
    /// - [`Handoff::t0`](super::Handoff::t0) and
    ///   [`Handoff::t1`](super::Handoff::t1) are times of the clock that
    ///   [`host_monotonic_ns`](karyos_sys::host_clock::host_monotonic_ns) reads.
    ///   That function belongs to the contract, although no signature leads to it:
    ///   its path and its clock stay for the whole major.
    ///   `t0` lies between the check of the gate and the operation that exposes,
    ///   and `t1` is read right after that operation returned. The gate measures
    ///   from its own reading in the check, so an earlier delay is not hidden.
    /// - At `t1` the kernel or the device has taken every datagram that this flush
    ///   gives it. A route on which it takes them from a ring at a time that the
    ///   half does not see gives no such time.
    /// - What a flush did not expose leaves only after a new check of the gate.
    ///
    /// A backend for which one of its routes cannot keep this answers `false`.
    ///
    /// The driver asks once, when it starts: the answer does not change during
    /// the life of the value. A backend that wraps another one passes the call
    /// on, else managed guards are refused over it.
    #[must_use]
    fn supports_managed_guards(&self) -> bool {
        false
    }

    /// The names of the backend's own counters, which the tools show beside
    /// those of the driver. The default names none.
    ///
    /// The driver asks once, while it is built: before any endpoint opens and
    /// before an agent starts. The set and its order stay the same for the life
    /// of the value. It has at most 128 counters ([`MAX_BACKEND_COUNTERS`]),
    /// each with a name of its own of 1 to 64 bytes in UTF-8 without a control
    /// character ([`check_backend_counters`]). A driver over a set that does not
    /// fit is not built, and drops the backend; it never cuts a set or a name.
    ///
    /// The driver allocates a cell for each and alone writes it. A counter for
    /// which its region has no room is not shown, and the driver counts it in
    /// `counters unavailable`; the others keep their places. The names belong to
    /// the backend, and may be the same as names of the driver.
    ///
    /// A backend that wraps another one passes this call and
    /// [`read_backend_counters`](Self::read_backend_counters) on, else the
    /// counters of the inner one are not shown.
    #[must_use]
    fn backend_counters(&self) -> Vec<BackendCounter> {
        Vec::new()
    }

    /// Writes the current value of each counter into `values`, in the order of
    /// [`backend_counters`](Self::backend_counters) and with exactly its length.
    /// The driver never makes this call when that names none.
    ///
    /// **When.** On the conductor's thread, in a duty cycle in which the
    /// positions of the streams are sampled too, and once more when the network
    /// closes: after the endpoints were retired, or without that when an agent
    /// did not stop in time. So the call can come between any two others: with
    /// halves out, after an agent has failed, and after
    /// [`poll`](Self::poll) answered `false`. What a half counts after the last
    /// call is lost. The last call is left out while a panic unwinds.
    ///
    /// **What it may do.** Less than [`poll`](Self::poll): it does not wait, asks
    /// no device and allocates nothing. A value that needs a device is refreshed
    /// in `poll`. The driver sets no bound for the call and catches no panic of
    /// it.
    ///
    /// **Values.** `values` holds what the last call left there, at first 0. A
    /// place that is not written keeps its value.
    ///
    /// - Each value stands alone: nobody reads several as one state.
    /// - A total ([`BackendCounter::event`]) begins at 0 with the backend value and
    ///   never falls during its life. The conformance suite looks at that, the
    ///   driver does not.
    /// - Each half counts exactly once in a total, from its opening to the last
    ///   call: also when its endpoint is reset, retires or fails, when
    ///   [`join`](Self::join) is refused, and when the half or what
    ///   [`Seat::close`] gave back is dropped. Its part of a gauge ends with it.
    /// - A sum that does not fit in 64 bits is not written, and a gauge of the
    ///   backend's own says so with 1.
    ///
    /// The halves count on the threads of their agents, and how the numbers come
    /// from there is the backend's own matter. One way: each half has a block of
    /// atomic words that its agent alone writes. When it closes or is dropped it
    /// first stores its final values, then a flag with `Release`, and never writes
    /// the block again. This call adds up the blocks and the sums that it kept.
    /// Between two calls the backend takes each block whose flag it reads with
    /// `Acquire`, adds its totals to the sums that it keeps, and lets it go.
    fn read_backend_counters(&mut self, values: &mut [u64]) {
        let _ = values;
    }
}

/// The place of one half: it travels to the thread of the agent that will hold
/// the half, which the half itself never leaves.
pub trait Seat: Send + 'static {
    /// The half.
    type Half: 'static;
    /// What goes back to the conductor for [`Backend::join`].
    type Back: Send + 'static;

    /// Opens the half on the calling thread, without waiting. Other
    /// endpoints of the agent wait meanwhile, so what the half needs comes
    /// with the seat where that is possible.
    ///
    /// An agent that is late at a stop can still make this call when the
    /// endpoint and the [`Backend`] value are gone. It then opens the half or
    /// returns an error, and touches nothing that went with them.
    ///
    /// # Errors
    ///
    /// Returns an [`OpenError`]; the endpoint then fails for good.
    fn open(self) -> Result<Self::Half, OpenError>;

    /// Closes `half` on the thread that opened it, without waiting. A half
    /// dropped without this call closes too and gives nothing back.
    ///
    /// After this call nobody asks a TX half for completions
    /// ([`TxBackend::poll_completions`]) any more. The backend looks for the
    /// release of what was still in flight itself, in [`Backend::reset`] or
    /// [`Backend::retire`], and [`Progress::NotYet`] gives the device the time
    /// for it. A frame whose release is seen by then is not reported, whether it was
    /// sent or not. Only one without that evidence is, as
    /// [`TxItemOutcome::Unknown`](super::TxItemOutcome::Unknown).
    ///
    /// When the RX half closes, handles of [`RxHalf::share_recv`] can still
    /// live, and other threads can be receiving on them. The driver does not
    /// wait for those threads first, so this call bears live handles. A
    /// backend whose resource cannot go while a handle lives answers
    /// [`Progress::NotYet`] from [`Backend::reset`] or [`Backend::retire`]
    /// until the last one is dropped, within its own bound. The handles of
    /// the sockets backend keep the port in use until then: a reopen can
    /// find the address in use, and the driver tries it again.
    ///
    /// The driver drops every handle without waiting for the backend, so an
    /// answer of [`Progress::NotYet`] does not keep one alive. A stop drops those
    /// that are left before it asks for any reset or retirement, and asks for
    /// none when an agent does not stop in time. When exactly a handle goes
    /// before that is not promised.
    fn close(half: Self::Half) -> Self::Back;
}

/// What the TX half of a backend gives back.
pub type TxBack<B> = <<B as Backend>::TxSeat as Seat>::Back;

/// What the RX half of a backend gives back.
pub type RxBack<B> = <<B as Backend>::RxSeat as Seat>::Back;

/// The seats of one epoch of an endpoint, and its capabilities, which the
/// conductor needs before a half exists.
#[derive(Debug)]
pub struct Seats<B: Backend + ?Sized> {
    /// The seat for the sender agent.
    pub tx: B::TxSeat,
    /// The seat for the receiver agent.
    pub rx: B::RxSeat,
    /// The capability snapshot of the epoch.
    pub capabilities: CapabilitySnapshot,
}

/// Where an address is now, seen from one interface ([`Backend::on_interface`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnInterface {
    /// The interface exists and has it, whatever others have it too.
    Yes,
    /// The interface does not exist, or another one has the address and it has not.
    No,
    /// The interface exists, and no interface has the address.
    Nowhere,
}

/// How far one call of [`Backend::reset`] or [`Backend::retire`] came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Progress {
    /// The report is full: empty it and call again.
    More,
    /// Nothing more to do now, for example while a handle of
    /// [`RxHalf::share_recv`] still lives ([`Seat::close`]): call again in
    /// the next duty cycle. The backend bounds how long it takes from here to
    /// [`Done`](Self::Done) or an error. [`More`](Self::More) may come in between,
    /// when what it waited for gives more items than one report holds.
    ///
    /// The driver has no bound of its own for it
    /// ([`Backend::detach_bound`] is about halves that do not come back). Over a
    /// backend that never ends, the endpoint stays in its reset or retirement
    /// and keeps its address, and a stop of the driver does not return. Such a
    /// backend breaks this rule, so what the driver does then is no promise: a
    /// later one may give the endpoint up.
    ///
    /// When the driver stops there is no next duty cycle. It then asks all its
    /// endpoints again and again, each time after a call of [`Backend::poll`],
    /// and waits for the longest of these bounds. It pauses between two rounds;
    /// how long is no part of the contract (today it is one millisecond).
    /// Meanwhile it serves no client and its heartbeat stands still, so clients
    /// can take it for dead. A short bound keeps a stop short.
    NotYet,
    /// Finished.
    Done,
}

/// What the driver chooses for one endpoint; everything else is configuration
/// of the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndpointRequest {
    /// The local address; port 0 lets the backend choose. A reopen names the
    /// address that the endpoint had. For a membership the driver may ask for the
    /// address of the group here: it selects what the endpoint receives, and is no
    /// source address.
    pub local: SocketAddr,
    /// The multicast group that the endpoint joins, if any. It also says how the
    /// endpoint sends to groups, to this one and to others: with this TTL and this
    /// loopback, and over the interface of the join when the membership selects one, by
    /// a specified address or an index other than 0. When it selects none, the backend
    /// may choose the interface, subject to the scope of the destination. A request
    /// with [`group_tx`](Self::group_tx) too is refused.
    pub multicast: Option<MulticastConfig>,
    /// The endpoint sends to multicast groups without joining one, and how
    /// ([`GroupTx`]). `None` with no `multicast` either: it sends to no group, and
    /// [`TxHalf::add_route`] refuses one.
    pub group_tx: Option<GroupTx>,
    /// The endpoint carries timed queues (ADR-0109). Unicast only: a request with
    /// `multicast` or `group_tx` too is refused.
    pub etf_route: bool,
    /// The interface that the endpoint is bound to (ADR-0158), by the number of
    /// [`Backend::interface_index`]. Since contract 1.1.
    ///
    /// Every datagram leaves over it, whatever the routing tables say, and only what
    /// arrives on it is received. If it is lost, sends fail or nothing leaves; none
    /// takes another interface. For unicast endpoints: a request with `multicast`,
    /// `group_tx` or `etf_route` too is refused.
    ///
    /// - An unspecified IPv4 [`local`](Self::local) asks for an address of this
    ///   interface. The backend chooses it in the same open, and
    ///   [`CapabilitySnapshot::local`] names it. The request is refused if there is
    ///   none, as [`OpenError::InvalidConfig`] with the field `device` and the number
    ///   of the interface, and for the unspecified IPv6 address.
    /// - [`Capability::DeviceBinding`](super::Capability::DeviceBinding) says what
    ///   became of it. `Active`: bound. A backend, or a host, that cannot bind, or that
    ///   refuses it for lack of a right, opens the endpoint with the address alone and
    ///   says `Fallback` with the reason. The routing tables then choose the interface.
    /// - An interface that does not exist is no reason for that: the open fails.
    /// - A backend that does not know this field opens without it and leaves the
    ///   capability `NotRequested`. The driver takes that as not bound.
    ///
    /// A reopen binds again, to the interface that has this number then.
    pub device: Option<NonZeroU32>,
    /// TX slots. A new endpoint can begin with fewer free ones, as [`Backend`]
    /// says. The table sizes stay the same over a reopen.
    pub tx_slots: NonZeroU16,
    /// TX queues.
    pub max_queues: NonZeroU16,
    /// Routes.
    pub max_routes: NonZeroU16,
    /// Capabilities whose absence fails the open, the reopen or, for the
    /// path MTU, the route.
    pub require: CapabilitySet,
}

impl EndpointRequest {
    /// A unicast endpoint at `local` with the default table sizes and no
    /// required capability.
    #[must_use]
    pub const fn new(local: SocketAddr) -> Self {
        Self {
            local,
            multicast: None,
            group_tx: None,
            etf_route: false,
            device: None,
            tx_slots: DEFAULT_TX_SLOTS,
            max_queues: DEFAULT_MAX_QUEUES,
            max_routes: DEFAULT_MAX_ROUTES,
            require: CapabilitySet::EMPTY,
        }
    }
}

/// How an endpoint sends to multicast groups that it does not join (ADR-0150).
///
/// It holds for every datagram that the endpoint sends to a group, on every
/// route and queue. It changes nothing for unicast datagrams of the same
/// endpoint.
///
/// **The interface** is that of [`EndpointRequest::local`]:
///
/// - With a specified address, the backend chooses at the open one interface of
///   its own that has this address, in IPv4 and in IPv6. Every datagram for a
///   group leaves over it, with the address as its source. Neither a routing
///   table nor the group changes that. If more than one interface has the
///   address, which one is chosen is not promised. If none has it, the request
///   is refused.
/// - A scope ID other than 0 in an IPv6 address names the interface by its index,
///   also with the unspecified address. The request is refused if that interface
///   does not have the specified address. A link-local address needs a scope ID:
///   without one a backend may refuse the request.
/// - With the unspecified address and no scope ID, the backend decides the
///   interface and the source address.
///
/// The source port is the bound port of the endpoint.
///
/// An interface fixed by a specified local address or a nonzero local scope ID
/// stays fixed for the epoch, also when the address moves to another interface or
/// goes away. A specified local address stays the source address. With an
/// unspecified local address, the backend may select the source address for each
/// datagram. Without either constraint, it may also select the interface for each
/// datagram, subject to the scope of the destination. If sending under these
/// constraints becomes impossible, it fails as any send does. A reopen resolves
/// the interface again.
///
/// **No membership.** Sending to a group needs no join, for no group. The backend
/// joins none for this. It is not promised that nothing sent to a group arrives
/// at the endpoint: the driver drops what is not for it.
///
/// A backend that does not support what the request asks refuses the open or the
/// reopen with [`OpenError::InvalidConfig`] and a `field` that begins with
/// `group_tx`. It never opens the endpoint with other values. A failure of the
/// system is reported as in every open, for example as [`OpenError::Os`]. What
/// concerns one group alone is refused by [`TxHalf::add_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GroupTx {
    /// TTL (IPv4) or hop limit (IPv6) of the datagrams. With 0 none leaves the
    /// host.
    pub ttl: u8,
    /// Whether datagrams that this endpoint sends can also reach receivers on the
    /// chosen interface within the networking domain of the backend: for sockets,
    /// those of the host. With `true` they are eligible for it, and the ordinary
    /// rules of reception and loss apply. With `false` they are not delivered
    /// there; on an interface that is itself the loopback of the host, nothing is
    /// promised for `false`.
    ///
    /// A backend that cannot deliver them refuses `true`. One in whose domain no
    /// such receiver can exist during the epoch has nothing to deliver and may
    /// take it. That a device belongs to one process does not show this: the same
    /// backend can have a subscription.
    pub loopback: bool,
}

impl GroupTx {
    /// TTL 1 and loopback on.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ttl: DEFAULT_MULTICAST_TTL,
            loopback: true,
        }
    }
}

impl Default for GroupTx {
    fn default() -> Self {
        Self::new()
    }
}

/// The TX half of an endpoint as the sender agent uses it: the data calls of
/// [`TxBackend`] and the routes and queues they need.
///
/// Every call runs on the thread of the agent that holds the half, and none
/// waits.
pub trait TxHalf: TxBackend {
    /// The capability snapshot of the half's epoch.
    #[must_use]
    fn capabilities(&self) -> &CapabilitySnapshot;

    /// The failure that stopped the half: it sends nothing more until its
    /// endpoint is reset. The sender agent asks after every duty cycle, and
    /// the driver then resets the endpoint. `None` while the half works,
    /// also while it waits for its link ([`TxBackend`]).
    ///
    /// Asking does not clear it, and a later failure does not replace it:
    /// the first one stays until the half is gone, and a reset makes a new
    /// half.
    #[must_use]
    fn failure(&self) -> Option<BackendFailure>;

    /// Adds a route to `destination`.
    ///
    /// A multicast group needs an endpoint that was opened with
    /// [`EndpointRequest::group_tx`] or [`EndpointRequest::multicast`]. With
    /// neither, the answer is [`RouteError::Unsupported`]. The endpoint does not
    /// need to have joined this group.
    ///
    /// A scope ID other than 0 in the group must name the interface that is fixed for
    /// the epoch. If the request fixed none, it selects the interface for this route.
    /// A backend that cannot do that, or a scope ID that names another interface, is
    /// `Unsupported`.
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
    /// From the first call on the queue takes no claim, commit or flush: each is
    /// refused with `UnknownQueue`, and no gate is asked.
    ///
    /// `more` is true exactly when pending items remain, and then `returned` is
    /// positive. Submitted items do not delay the close. They remain the endpoint's
    /// responsibility under [`poll_completions`](TxBackend::poll_completions), reset
    /// and retirement. Closing the queue does not release their storage, and their
    /// completions change nothing in a queue that is opened later.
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
    /// The entries have the form of the Linux error queue, and until now only the
    /// sockets backend has them. A second form, for a device that tells of its
    /// drops in another way, can come beside this one as a method with a default.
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
    ///
    /// Until now only the sockets backend has one. A timed route with another
    /// clock can come beside this as a method with a default.
    fn tai_now_ns(&mut self) -> Option<u64> {
        None
    }
}

/// The RX half of an endpoint as the receiver agent uses it.
///
/// Every call runs on the thread of the agent that holds the half, and none
/// waits.
pub trait RxHalf: RxBackend {
    /// The capability snapshot of the half's epoch.
    #[must_use]
    fn capabilities(&self) -> &CapabilitySnapshot;

    /// The failure that stopped the half: it receives nothing more until its
    /// endpoint is reset. The receiver agent asks after every duty cycle,
    /// and the driver then resets the endpoint. `None` while the half works.
    ///
    /// Asking does not clear it, and a later failure does not replace it:
    /// the first one stays until the half is gone, and a reset makes a new
    /// half.
    #[must_use]
    fn failure(&self) -> Option<BackendFailure>;

    /// The datagram limit in bytes: a longer datagram is dropped as
    /// oversize.
    #[must_use]
    fn max_datagram(&self) -> u16;

    /// A receive handle of its own for a receive shard (ADR-0127 decision
    /// 1). While shards receive, the half's owner does not poll it, so each
    /// datagram is received once.
    ///
    /// A handle can outlive its half: a backend that shares keeps what the
    /// handles use until each is dropped ([`Seat::close`]). The default does
    /// not share, and the receiver then polls the half itself.
    ///
    /// # Errors
    ///
    /// The OS error of the duplication, or `ENOSYS` for a backend that
    /// does not share.
    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        Err(Errno::NOSYS)
    }

    /// Applies `errno`, which a handle of [`share_recv`](Self::share_recv)
    /// received. An error that would stop the half stops it, as if its own
    /// poll had received it, and [`failure`](Self::failure) then gives it; any
    /// other changes nothing. On a half that has stopped it changes nothing
    /// either: the first failure stays.
    ///
    /// There is no default, so that a backend that shares cannot forget it.
    /// One that does not share never gets the call and has an empty body.
    fn shared_recv_failed(&mut self, errno: Errno);
}
