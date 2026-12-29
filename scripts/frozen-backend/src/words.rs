// SPDX-License-Identifier: Apache-2.0

//! What the contract offers a backend and [`port`](crate::port) does not use.
//!
//! Each function names all of one kind as it was in contract 1.0. One that is
//! removed, renamed or has other fields no longer builds here. Nothing runs them.
//! The documentation of the crate says which items are in neither module.

use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};

use karyos_io::backend::driver::{
    BackendCounter, BackendCounterKind, BackendCountersError, BufferSize, CapabilitySet,
    CapabilitySnapshot, ClockInfo, ContractVersion, CopyMode, EndpointRequest, GroupTx,
    InterfaceSel, MAX_BACKEND_COUNTERS, Membership, ObservationPoints, Platform, Progress,
    QueueAssignment, check_backend_counters,
};
use karyos_io::backend::{
    Authority, BackendEpoch, BackendFailure, BorrowError, Budget, Capability, CapabilityState,
    ClaimError, ClockDomain, ClockEpoch, CommitError, EtfQueue, FlushStop, Handoff, InstanceId,
    Observation, ObservationPoint, OpenError, PathId, PendingCause, QueueError, Reason, Release,
    ReportWriter, ReturnReason, RouteError, RouteId, RxDatagram, RxDrop, RxDropReason, RxHandler,
    RxStop, SendError, SenderGate, SenderToken, SubmissionId, TxEntry, TxEvent, TxItemOutcome,
    TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::{EtfDrainError, MulticastConfig};
use karyos_io::sockets::errqueue::{ErrEntry, TxtimeCode};
use karyos_io::sockets::ops::{Errno, RecvResult};
use karyos_sys::host_clock::host_monotonic_ns;
use karyos_sys::log_buffer::{LeaseCopyError, ReadLease};

/// The capabilities, and the set of all of them.
#[must_use]
pub fn capabilities() -> ([Capability; 14], CapabilitySet, bool) {
    let all = [
        Capability::DontFragment,
        Capability::TxBatch,
        Capability::RxBatch,
        Capability::Gso,
        Capability::Gro,
        Capability::KernelStamps,
        Capability::HardwareStamps,
        Capability::BusyPoll,
        Capability::UserObservations,
        Capability::SendBuffer,
        Capability::RecvBuffer,
        Capability::PathMtu,
        Capability::UringRing,
        Capability::XdpSocket,
    ];
    let set = all
        .into_iter()
        .fold(CapabilitySet::EMPTY, CapabilitySet::with);
    (
        all,
        set,
        set.iter().all(|capability| set.contains(capability)),
    )
}

/// The reasons.
#[must_use]
pub const fn reasons(errno: i32, effective: u32) -> [Reason; 9] {
    [
        Reason::NotBuilt,
        Reason::Platform,
        Reason::LibraryApi,
        Reason::Unsupported { errno },
        Reason::Denied { errno },
        Reason::ProbeFailed { errno },
        Reason::Inconclusive,
        Reason::BelowRequest { effective },
        Reason::Unverified,
    ]
}

/// The states.
#[must_use]
pub const fn states(reason: Reason) -> [CapabilityState; 4] {
    [
        CapabilityState::Active,
        CapabilityState::Fallback(reason),
        CapabilityState::Unavailable(reason),
        CapabilityState::NotRequested,
    ]
}

/// A snapshot with each of its fields set, from what its constructor made.
pub fn fill(snapshot: &mut CapabilitySnapshot, state: CapabilityState, group: IpAddr) {
    snapshot.instance = InstanceId::FIRST;
    snapshot.epoch = BackendEpoch::FIRST;
    snapshot.platform = Platform::current();
    snapshot.copy_mode = CopyMode::Staged;
    snapshot.local = SocketAddr::new(group, 0);
    snapshot.interface = Some(1);
    snapshot.queue_assignment = QueueAssignment::BackendAssigned;
    snapshot.max_datagram = 1;
    let mut points = ObservationPoints::NONE;
    points.send_return = true;
    points.recv_return = true;
    snapshot.observation_points = points;
    let mut clock = ClockInfo::new(ClockDomain::HostMonotonic, ClockEpoch::new(1), 1);
    clock.domain = ClockDomain::HostMonotonic;
    clock.epoch = ClockEpoch::new(2);
    clock.granularity_ns = 1;
    snapshot.clock = clock;
    snapshot.dont_fragment = state;
    snapshot.tx_batch = state;
    snapshot.rx_batch = state;
    snapshot.gso = state;
    snapshot.gro = state;
    snapshot.kernel_stamps = state;
    snapshot.hardware_stamps = state;
    snapshot.busy_poll = state;
    snapshot.user_observations = state;
    let mut buffer = BufferSize::NOT_REQUESTED;
    buffer.requested = None;
    buffer.effective = Some(1);
    buffer.state = state;
    snapshot.send_buffer = buffer;
    snapshot.recv_buffer = buffer;
    let mut member = Membership::new(group, InterfaceSel::Index(1));
    member.group = group;
    member.interface = InterfaceSel::Index(2);
    snapshot.multicast = Some(member);
    snapshot.enobufs_reported = true;
    snapshot.set_state(Capability::XdpSocket, state);
    let _ = snapshot.state(Capability::XdpSocket);
}

/// The platforms and the ways to assign queues.
pub const PLATFORMS: ([Platform; 2], [QueueAssignment; 2]) = (
    [Platform::Linux, Platform::MacOs],
    [
        QueueAssignment::KernelSelected,
        QueueAssignment::BackendAssigned,
    ],
);

/// The group, the interface, the TTL and the loopback of a multicast endpoint.
pub type Multicast = (IpAddr, InterfaceSel, u8, bool);

/// Every part of a request.
#[must_use]
pub const fn request(
    request: &EndpointRequest,
) -> (
    SocketAddr,
    Option<Multicast>,
    Option<(u8, bool)>,
    bool,
    [NonZeroU16; 3],
    CapabilitySet,
) {
    let multicast = match request.multicast {
        Some(MulticastConfig {
            group,
            interface,
            ttl,
            loopback,
            ..
        }) => Some((group, interface, ttl, loopback)),
        None => None,
    };
    let group_tx = match request.group_tx {
        Some(GroupTx { ttl, loopback, .. }) => Some((ttl, loopback)),
        None => None,
    };
    (
        request.local,
        multicast,
        group_tx,
        request.etf_route,
        [request.tx_slots, request.max_queues, request.max_routes],
        request.require,
    )
}

/// The address or the index of an interface.
#[must_use]
pub fn interface(interface: InterfaceSel) -> Option<u32> {
    match interface {
        InterfaceSel::Address(address) => Some(u32::from(address)),
        InterfaceSel::Index(index) => Some(index),
        _ => None,
    }
}

/// Every part of the configuration of a queue.
#[must_use]
pub fn queue(config: TxQueueConfig) -> (Authority, RouteId, NonZeroU16, Option<[u32; 3]>) {
    let etf = config.etf.map(
        |EtfQueue {
             interface,
             priority,
             delta_ns,
             ..
         }| [interface, priority, delta_ns],
    );
    (config.authority, config.route, config.max_pending, etf)
}

/// Why a claim fails.
#[must_use]
pub const fn claims(len: usize, max: u16) -> [ClaimError; 7] {
    [
        ClaimError::Empty,
        ClaimError::TooLarge { len, max },
        ClaimError::QueueFull { max_pending: max },
        ClaimError::PoolExhausted,
        ClaimError::UnknownQueue,
        ClaimError::NotActive,
        ClaimError::IdentityExhausted,
    ]
}

/// Why a commit fails.
#[must_use]
pub const fn commits(len: usize, capacity: usize) -> [CommitError; 5] {
    [
        CommitError::Empty,
        CommitError::LengthExceedsClaim { len, capacity },
        CommitError::UnsupportedOption,
        CommitError::UnknownQueue,
        CommitError::NotActive,
    ]
}

/// Why a borrowed submission fails, beside the errors of [`port`](crate::port).
pub const BORROWS: BorrowError = BorrowError::LedgerFull;

/// Why a datagram is not sent.
#[must_use]
pub const fn sends(errno: i32) -> [SendError; 9] {
    [
        SendError::MessageTooLarge,
        SendError::Unreachable { errno },
        SendError::AddressUnavailable,
        SendError::Denied { errno },
        SendError::WouldBlock,
        SendError::NoBuffers,
        SendError::PeerRefused,
        SendError::Cancelled,
        SendError::Other { errno },
    ]
}

/// Why a half stops.
#[must_use]
pub const fn failures(errno: i32) -> [BackendFailure; 3] {
    let operation = "send";
    [
        BackendFailure::Os { operation, errno },
        BackendFailure::Invariant { operation },
        BackendFailure::NotActive,
    ]
}

/// Why a queue does not work.
#[must_use]
pub const fn queues(reason: Reason) -> [QueueError; 11] {
    [
        QueueError::UnknownQueue,
        QueueError::QueueLimit,
        QueueError::RouteUnknown,
        QueueError::RouteInUse,
        QueueError::OverCommitted {
            requested: 2,
            free: 1,
        },
        QueueError::ReportNotEmpty,
        QueueError::IdentityExhausted,
        QueueError::NotActive,
        QueueError::NeedsReset,
        QueueError::EtfUnavailable { reason },
        QueueError::EtfRefused,
    ]
}

/// Why a route does not work.
pub const ROUTES: [RouteError; 9] = [
    RouteError::RouteLimit,
    RouteError::Unknown,
    RouteError::InUse,
    RouteError::FamilyMismatch,
    RouteError::Unsupported,
    RouteError::PathTooSmall {
        datagram: 1,
        overhead: 28,
        route_mtu: 28,
    },
    RouteError::PathUnverified,
    RouteError::IdentityExhausted,
    RouteError::NotActive,
];

/// Why an endpoint does not open or end.
#[must_use]
pub const fn opens(errno: i32, state: CapabilityState) -> [OpenError; 11] {
    [
        OpenError::InvalidConfig {
            field: "local",
            value: 1,
        },
        OpenError::ProtectionUnavailable,
        OpenError::RequiredCapability {
            capability: Capability::PathMtu,
            state,
        },
        OpenError::Os {
            operation: "bind",
            errno,
        },
        OpenError::InstanceExhausted,
        OpenError::EpochExhausted,
        OpenError::ResetIncomplete,
        OpenError::Retired,
        OpenError::BoundExpired,
        OpenError::HalvesNotJoined,
        OpenError::NoCapacity,
    ]
}

/// How far a reset or a retirement is.
pub const PROGRESS: [Progress; 3] = [Progress::More, Progress::NotYet, Progress::Done];

/// Why an item comes back.
pub const RETURNS: [ReturnReason; 6] = [
    ReturnReason::Cancelled,
    ReturnReason::QueueClosed,
    ReturnReason::Reset,
    ReturnReason::NeighbourUnresolved,
    ReturnReason::NeighbourTableFull,
    ReturnReason::LinkDown,
];

/// What happened to an item, except [`TxItemOutcome::Pending`].
pub const OUTCOMES: [TxItemOutcome; 4] = [
    TxItemOutcome::Submitted {
        release: Release::AtSubmission,
    },
    TxItemOutcome::Submitted {
        release: Release::Deferred,
    },
    TxItemOutcome::Returned {
        reason: ReturnReason::Reset,
    },
    TxItemOutcome::Unknown,
];

/// Why an item is still pending.
#[must_use]
pub const fn pending(error: SendError, failure: BackendFailure) -> [TxItemOutcome; 9] {
    [
        TxItemOutcome::Pending {
            cause: PendingCause::GateDenied,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::WouldBlock,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::NoBuffers,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::Interrupted,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::ErrorLost,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::NotAttempted,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::PeerError,
        },
        TxItemOutcome::Pending {
            cause: PendingCause::Faulted(error),
        },
        TxItemOutcome::Pending {
            cause: PendingCause::Failed(failure),
        },
    ]
}

/// Why a flush stops.
#[must_use]
pub const fn flushes(
    error: SendError,
    queue: QueueError,
    failure: BackendFailure,
) -> [FlushStop; 14] {
    [
        FlushStop::Exposed,
        FlushStop::ErrorLost,
        FlushStop::QueueEmpty,
        FlushStop::GateDenied,
        FlushStop::HeadExceedsBudget { head_len: 1 },
        FlushStop::ReportNotEmpty,
        FlushStop::GateError {
            permitted: 2,
            offered: 1,
        },
        FlushStop::PeerError,
        FlushStop::WouldBlock,
        FlushStop::NoBuffers,
        FlushStop::Interrupted,
        FlushStop::Faulted(error),
        FlushStop::Queue(queue),
        FlushStop::Failed(failure),
    ]
}

/// Why a poll stops.
#[must_use]
pub const fn polls(failure: BackendFailure) -> [RxStop; 6] {
    [
        RxStop::Budget,
        RxStop::WouldBlock,
        RxStop::NoBuffers,
        RxStop::HandlerStopped,
        RxStop::Interrupted,
        RxStop::Failed(failure),
    ]
}

/// The datagrams that a poll drops.
#[must_use]
pub const fn drops(source: Option<SocketAddr>) -> [RxDrop; 5] {
    [
        RxDrop::new(
            RxDropReason::Oversize {
                limit: 1,
                received: None,
            },
            source,
        ),
        RxDrop::new(RxDropReason::UnsupportedSource, source),
        RxDrop::new(RxDropReason::Malformed, source),
        RxDrop::new(RxDropReason::NotLocal, source),
        RxDrop::new(RxDropReason::Checksum, source),
    ]
}

/// The parts of a datagram that is dropped, and the report of it.
pub fn drop_one<H: RxHandler>(
    handler: &mut H,
    dropped: RxDrop,
) -> (RxDropReason, Option<SocketAddr>) {
    handler.dropped(dropped);
    (dropped.reason, dropped.source)
}

/// The parts of a datagram that is delivered.
#[must_use]
pub const fn datagram<'a>(
    datagram: &RxDatagram<'a>,
) -> (
    &'a [u8],
    SocketAddr,
    PathId,
    BackendEpoch,
    Option<Observation>,
) {
    (
        datagram.bytes(),
        datagram.source(),
        datagram.path(),
        datagram.epoch(),
        datagram.observation(),
    )
}

/// The events of a submission.
#[must_use]
pub const fn events(
    id: SubmissionId,
    token: SenderToken,
    observation: Observation,
    error: SendError,
) -> [TxEvent; 6] {
    [
        TxEvent::Released { id, token },
        TxEvent::SendResult {
            id,
            token,
            result: Ok(()),
        },
        TxEvent::SendResult {
            id,
            token,
            result: Err(error),
        },
        TxEvent::Timestamp {
            id,
            token,
            observation,
        },
        TxEvent::ObservationLost { id, token },
        TxEvent::Unmatched { observation },
    ]
}

/// Where an observation is taken.
pub const POINTS: [ObservationPoint; 6] = [
    ObservationPoint::SendReturn,
    ObservationPoint::RecvReturn,
    ObservationPoint::KernelTx,
    ObservationPoint::KernelRx,
    ObservationPoint::HardwareTx,
    ObservationPoint::HardwareRx,
];

/// The clocks that an observation is read from.
pub const CLOCKS: [ClockDomain; 4] = [
    ClockDomain::HostMonotonic,
    ClockDomain::Realtime,
    ClockDomain::Tai,
    ClockDomain::Phc(1),
];

/// Observations at each point.
#[must_use]
pub fn observations(domain: ClockDomain, time_ns: u64) -> Vec<Observation> {
    POINTS
        .into_iter()
        .map(|point| Observation::new(point, domain, ClockEpoch::new(1), time_ns, 1))
        .collect()
}

/// The parts of an observation: the point, the clock, its epoch, the time and the
/// uncertainty.
#[must_use]
pub const fn observed(observation: &Observation) -> (ObservationPoint, ClockDomain, [u64; 3]) {
    (
        observation.point,
        observation.domain,
        [
            observation.epoch.get(),
            observation.time_ns,
            observation.uncertainty_ns,
        ],
    )
}

/// The error of a drain, and what a drain gives.
#[must_use]
pub const fn drains(errno: i32, txtime_ns: u64) -> (EtfDrainError, [ErrEntry; 5]) {
    (
        EtfDrainError::Os { errno },
        [
            dropped(txtime_ns, TxtimeCode::InvalidParam),
            dropped(txtime_ns, TxtimeCode::Missed),
            dropped(txtime_ns, TxtimeCode::Other(9)),
            ErrEntry::OtherOrigin { origin: 1 },
            ErrEntry::Truncated,
        ],
    )
}

const fn dropped(txtime_ns: u64, code: TxtimeCode) -> ErrEntry {
    ErrEntry::Txtime {
        txtime_ns,
        code,
        errno: 0,
    }
}

/// What a receive handle writes.
#[must_use]
pub const fn received(source: Option<SocketAddr>) -> [RecvResult; 2] {
    [
        RecvResult::Datagram {
            len: 1,
            truncated: None,
            source,
        },
        RecvResult::Error(Errno::NOSYS),
    ]
}

/// The numbers of the operating system, except those of [`port`](crate::port).
#[must_use]
pub const fn errnos(raw: i32) -> [Errno; 17] {
    [
        Errno::PERM,
        Errno::INTR,
        Errno::BADF,
        Errno::NOMEM,
        Errno::ACCES,
        Errno::FAULT,
        Errno::INVAL,
        Errno::NOTSOCK,
        Errno::MSGSIZE,
        Errno::ADDRNOTAVAIL,
        Errno::NETDOWN,
        Errno::NETUNREACH,
        Errno::CONNABORTED,
        Errno::NOBUFS,
        Errno::CONNREFUSED,
        Errno::HOSTUNREACH,
        Errno::from_raw(raw),
    ]
}

/// What a backend that supports managed guards tells a gate after a send.
pub fn hand_over(gate: &mut impl SenderGate, count: u16, send: impl FnOnce()) {
    let t0 = Some(host_monotonic_ns());
    send();
    let t1 = Some(host_monotonic_ns());
    gate.handed_over(Handoff { t0, t1, count });
}

/// What a counter says of itself, for a backend that wraps another one.
#[must_use]
pub fn counter(counter: &BackendCounter) -> (&str, [BackendCounterKind; 3]) {
    let kinds = [
        counter.kind(),
        BackendCounterKind::Event,
        BackendCounterKind::Gauge,
    ];
    (counter.name(), kinds)
}

/// Whether a driver takes the counters, and each reason for which it does not.
///
/// # Errors
///
/// The first reason.
pub fn counters(
    counters: &[BackendCounter],
) -> Result<[BackendCountersError; 5], BackendCountersError> {
    check_backend_counters(counters)?;
    Ok([
        BackendCountersError::TooMany {
            count: counters.len(),
            limit: MAX_BACKEND_COUNTERS,
        },
        BackendCountersError::EmptyName { index: 0 },
        BackendCountersError::NameTooLong { index: 0 },
        BackendCountersError::ControlCharacter { index: 0 },
        BackendCountersError::Duplicate { index: 1 },
    ])
}

/// What a lease says of itself beside its length, and why its copy fails.
#[must_use]
pub fn lease(lease: &ReadLease) -> (bool, [u64; 2], [LeaseCopyError; 2]) {
    (
        lease.is_empty(),
        [lease.position(), lease.next()],
        [
            LeaseCopyError::TooSmall { needed: 1 },
            LeaseCopyError::Changed,
        ],
    )
}

/// A report that a backend makes for itself, and takes the entries from.
#[must_use]
pub fn report() -> (bool, Option<TxEntry>) {
    let mut report = TxReport::new();
    (report.is_empty(), report.pop_front())
}

/// Writes `entry`, where a backend hands the writer to a function of its own.
///
/// # Errors
///
/// The report is full.
pub fn write(writer: &mut ReportWriter<'_>, entry: TxEntry) -> Result<(), TxEntry> {
    writer.push(entry)
}

/// Whether an endpoint does not open because its address is in use.
#[must_use]
pub fn address_in_use(error: &OpenError) -> bool {
    error.address_in_use()
}

/// The identities of an endpoint, from their numbers and as the next one.
///
/// # Errors
///
/// No instance is left after the last one.
pub const fn endpoints(
    instance: InstanceId,
    number: NonZeroU32,
) -> Result<([InstanceId; 2], BackendEpoch), OpenError> {
    let next = match instance.next() {
        Ok(next) => next,
        Err(error) => return Err(error),
    };
    Ok(([InstanceId::new(number), next], BackendEpoch::new(number)))
}

/// The authorities: the first, one from its number, and the one after it.
#[must_use]
pub const fn authorities(number: NonZeroU64) -> (Authority, NonZeroU64, Option<Authority>) {
    let authority = Authority::new(number);
    (Authority::FIRST, authority.get(), authority.next())
}

/// A token, and its number.
#[must_use]
pub const fn token(number: u64) -> (SenderToken, u64) {
    let token = SenderToken::new(number);
    (token, token.get())
}

/// What a driver hands to a backend, made as a driver makes it. A backend that
/// wraps another one, and the tests of a backend, make it too.
#[must_use]
pub const fn handed(
    local: SocketAddr,
    group: IpAddr,
    route: RouteId,
    max_pending: NonZeroU16,
    time_ns: u64,
) -> (
    EndpointRequest,
    MulticastConfig,
    TxQueueConfig,
    EtfQueue,
    [TxOptions; 2],
    Budget,
) {
    (
        EndpointRequest::new(local),
        MulticastConfig::new(group, InterfaceSel::Index(1)),
        TxQueueConfig::new(Authority::FIRST, route, max_pending),
        EtfQueue::new(1, 2, 3),
        [TxOptions::none(), TxOptions::txtime(time_ns)],
        Budget::new(1, 2, 3),
    )
}

/// The values of a sender to groups that names none.
pub const GROUP_TX: GroupTx = GroupTx::new();
const _: () = assert!(GROUP_TX.ttl == 1 && GROUP_TX.loopback);

/// Requests of endpoints that send to groups: with the values of a sender that names
/// none, by both ways to get them, and with a TTL of its own.
#[must_use]
pub fn to_groups(local: SocketAddr, ttl: u8) -> [EndpointRequest; 3] {
    let mut own = GROUP_TX;
    own.ttl = ttl;
    own.loopback = false;
    [GROUP_TX, GroupTx::default(), own].map(|group_tx| {
        let mut request = EndpointRequest::new(local);
        request.group_tx = Some(group_tx);
        request
    })
}

/// Whether a core of version `core` serves a backend that is written for 1.0, for one
/// that says so before it is built into a driver.
#[must_use]
pub const fn served_by(core: ContractVersion) -> bool {
    core.serves(ContractVersion::new(1, 0))
}

/// The parts of the identities, and the version of the contract.
#[must_use]
pub const fn identities(
    ticket: TxTicket,
    queue: TxQueueId,
    route: RouteId,
    path: PathId,
    options: TxOptions,
    budget: Budget,
    version: ContractVersion,
) -> [u64; 16] {
    let id = ticket.id();
    let time = match options.txtime_ns() {
        Some(time) => time,
        None => 0,
    };
    [
        id.instance().get().get() as u64,
        id.epoch().get().get() as u64,
        id.slot() as u64,
        id.generation().get(),
        queue.epoch().get().get() as u64,
        queue.index() as u64,
        queue.generation().get() as u64,
        route.epoch().get().get() as u64,
        route.index() as u64,
        route.generation().get() as u64,
        path.get() as u64,
        time,
        budget.datagrams() as u64,
        budget.bytes(),
        version.major() as u64,
        version.minor() as u64,
    ]
}
