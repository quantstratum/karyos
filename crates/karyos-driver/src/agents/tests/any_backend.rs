// SPDX-License-Identifier: Apache-2.0

//! The agents and the endpoint table over a backend that is not the sockets
//! one (ADR-0145 step 4, karyos#1566): its halves are not `Send`, its seats can
//! refuse to open and its resets and retirements can take several cycles.

use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU64};
use std::rc::Rc;
use std::thread::ThreadId;

use karyos_io::backend::driver::{
    BackendCounter, CapabilitySnapshot, ContractVersion, EndpointRequest, OnInterface, Progress,
    RxHalf, Seat, Seats, TxHalf,
};
use karyos_io::backend::{
    BackendEpoch, Budget, CancelOutcome, Capability, CapabilityState, ClaimError,
    CompletionHandler, CompletionOutcome, Exposure, FlushOutcome, FlushRequest, FlushStop,
    GateDecision, Handoff, InstanceId, OpenError, PendingCause, QueueError, ReturnReason,
    RouteError, RouteId, RxBackend, RxHandler, RxOutcome, SenderGate, SenderToken, Spent,
    SubmissionId, TxBackend, TxEntry, TxEvent, TxItemOutcome, TxQueueConfig, TxQueueId, TxReport,
    TxTicket,
};
use karyos_io::sockets::OsSocket;
use karyos_io::sockets::backend::{Sockets, SocketsHeld};
use karyos_io::sockets::endpoint::{
    InterfaceSel, SocketsConfig, SocketsEndpoint, SocketsRx, SocketsTx,
};
use karyos_io::sockets::ops::{Errno, SocketOps};
use karyos_io::sockets::scripted::default_probes;

use super::super::endpoints::{EndpointError, EndpointEvent, Endpoints};
use super::halves::thread_of;
use super::*;
use crate::agents::test_backend::{OnDrop, scripted};

mod completions;
mod ended;

/// A call that the backend, a seat or a half got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Call {
    Open,
    Join,
    Reset,
    Reopen,
    Retire,
    OpenSeat(AgentKind),
    /// Any call on the open half.
    Use(AgentKind),
    Close(AgentKind),
    Flush,
    PollCompletions,
    /// What the table keeps of an endpoint was dropped.
    DropEndpoint,
    DropBackend,
    Poll,
    ReadCounters,
}

/// The calls so far, each once with its thread, in the order of the first.
#[derive(Debug, Clone, Default)]
pub(crate) struct Calls(Arc<Mutex<Vec<(Call, ThreadId)>>>);

impl Calls {
    fn note(&self, call: Call) {
        let thread = std::thread::current().id();
        let mut calls = self.0.lock().unwrap();
        if !calls.contains(&(call, thread)) {
            calls.push((call, thread));
        }
    }

    /// The threads that made `call`.
    pub(crate) fn threads(&self, call: Call) -> Vec<ThreadId> {
        let calls = self.0.lock().unwrap();
        let of_call = calls.iter().filter(|(made, _)| *made == call);
        of_call.map(|(_, thread)| *thread).collect()
    }
}

const REFUSED: OpenError = OpenError::Os {
    operation: "seat",
    errno: 5,
};

/// What happens to the next repair, on a queue of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RepairFault {
    /// It does not leave, and its exposure is unknown.
    Unknown,
    /// It leaves, and its queue faults after the flush, as a ring's can.
    Later,
    /// The same, and its frame is held until the reset: the queue looks full.
    LaterHeld,
    /// It leaves, and its frame stays in flight: the queue is only full.
    Busy,
    /// It leaves, and the flush reports nothing.
    Missing,
    /// It leaves, and the flush reports another datagram, as returned.
    Stray,
    /// It leaves, and the flush reports it twice, last as returned.
    Twice,
    /// The gate is asked, and then the socket would block, from now on.
    Blocked,
    /// The guard closes before the gate is asked, so it denies: the flush reports
    /// that and says no more.
    Denied,
    /// The same, and the frame is reported as submitted, once or after the denial.
    DeniedSent,
    DeniedTwice,
    /// The same, and the only report is of another datagram.
    DeniedStray,
}

impl RepairFault {
    /// Its queue takes no frame from then on. The others look healthy, and
    /// their faults are not the backend's to tell.
    fn takes_none(self) -> bool {
        matches!(self, Self::Unknown | Self::LaterHeld | Self::Busy)
    }

    /// The guard closes at the flush, after everything that looks at it before.
    fn closes(self) -> bool {
        matches!(
            self,
            Self::Denied | Self::DeniedSent | Self::DeniedTwice | Self::DeniedStray
        )
    }

    /// The backend says that only a reset clears it.
    fn needs_reset(self) -> bool {
        matches!(self, Self::Unknown | Self::Later | Self::LaterHeld)
    }
}

/// Asks its gate and exposes nothing.
struct Asks<'a, G>(&'a mut G);

impl<G: SenderGate> SenderGate for Asks<'_, G> {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        let _ = self.0.check(candidate);
        GateDecision::Deny
    }
}

/// What happens to the frames that a queue of more than one submits, from its
/// next flush on: each keeps its slot, so the queue looks full once all are
/// taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotFault {
    /// Then all of them fault, as completions of a ring can, and their slots
    /// are held until the reset.
    Held,
    /// They stay in flight.
    Busy,
}

/// A queue whose submitted frames keep their slots.
#[derive(Debug)]
pub(crate) struct KeptSlots {
    queue: (InstanceId, TxQueueId),
    fault: SlotFault,
    taken: usize,
    room: usize,
}

/// What a test tells the device behind a [`Local`].
#[derive(Debug, Default)]
pub(crate) struct Device {
    /// What happens to the next repair.
    pub(crate) repair_fault: Option<RepairFault>,
    /// So does each one after it.
    pub(crate) again: bool,
    /// The word of the guard that a [`RepairFault::Denied`] closes.
    pub(crate) closes: Option<Arc<karyos_client::HeapWords>>,
    /// The cell of its gate, and what it says once the gate has denied and before the
    /// flush returns its report.
    pub(crate) cell: Option<Arc<karyos_sys::applied_epoch::AppliedEpoch>>,
    pub(crate) applied: Vec<karyos_sys::applied_epoch::Applied>,
    /// The repair queues, and those that a fault met.
    pub(crate) repairs: Vec<(InstanceId, TxQueueId)>,
    pub(crate) faulted: Vec<(InstanceId, TxQueueId, RepairFault)>,
    /// What the next flush of a queue with this room begins there, the room of
    /// each queue of more than one frame, and those it began on.
    pub(crate) slot_fault: Option<(SlotFault, u16)>,
    pub(crate) rooms: Vec<((InstanceId, TxQueueId), u16)>,
    pub(crate) kept: Vec<KeptSlots>,
    /// While set, sends on queues with this room fail as if the network were
    /// unreachable. Each faults its queue until it is retried.
    pub(crate) unreachable: Option<u16>,
    pub(crate) stopped: Vec<(InstanceId, TxQueueId)>,
    /// How many of these were tried.
    pub(crate) unsent: usize,
    /// The call that answers [`Progress::NotYet`], or its error.
    pub(crate) busy: Option<(Call, Result<(), OpenError>)>,
    /// How often that call was made.
    pub(crate) asked: usize,
    /// The port of the endpoint for groups on this address is in use at each reopen.
    pub(crate) taken: Option<IpAddr>,
    /// The interface with this number has no address for an endpoint that names none.
    pub(crate) bare: Option<u32>,
    /// While set, [`Backend::has_address`] answers by `bare`. It is unknown otherwise.
    pub(crate) answers: bool,
    /// The interfaces it was asked about.
    pub(crate) asked_address: Vec<u32>,
    /// An open at the address of a group is refused, as by a backend that binds
    /// only to addresses of the host.
    pub(crate) no_group_bind: bool,
    /// The port of each open that was asked.
    pub(crate) opens: Vec<u16>,
    /// The addresses of the backend and the numbers of their interfaces, for
    /// [`Backend::owns_address`] and [`Backend::interface_index`]. Empty: those of
    /// the host. The endpoints for groups on an address report its interface from
    /// their next open or reopen on.
    pub(crate) interfaces: Vec<(IpAddr, u32)>,
    /// While set, [`Backend::on_interface`] answers from that list. It is unknown
    /// otherwise.
    pub(crate) tells: bool,
    /// What it was asked.
    pub(crate) looks: Vec<(u32, IpAddr)>,
    /// What the next reset or retirement returns, whatever it answers.
    pub(crate) owed: Vec<TxEntry>,
    /// Nothing is left to serve: [`Backend::poll`] answers `false`.
    pub(crate) ended: bool,
    /// How long each reset and retirement takes, by the time that the backend
    /// is polled with (ns), and whether it then fails at its bound.
    pub(crate) takes: Option<u64>,
    pub(crate) expires: bool,
    pub(crate) joins: usize,
    /// How often the backend was polled, and the last time it got.
    pub(crate) polls: usize,
    pub(crate) now: u64,
    /// The calls for completions: of which half, and with what budget.
    pub(crate) completed: Vec<(InstanceId, Budget)>,
    /// What the next one reports, and that it spends beside.
    pub(crate) events: Vec<TxEvent>,
    pub(crate) spends: Spent,
    /// A TX half has work that only such a call does.
    pub(crate) works: bool,
    /// The flushes and the calls for completions, in order.
    pub(crate) order: Vec<Call>,
    /// Closed queues have frames in flight. The next call for completions
    /// says that these are done, once `landed` is set.
    pub(crate) in_flight: bool,
    pub(crate) landed: bool,
    /// What the next read of the backend's own counters writes, each place
    /// that has a value.
    pub(crate) values: Vec<Option<u64>>,
    /// The reads, what the last one found in its slice, and whether an
    /// endpoint had been retired by then.
    pub(crate) reads: usize,
    pub(crate) found: Vec<u64>,
    pub(crate) read_after_retire: bool,
    /// The next read panics.
    pub(crate) read_panics: bool,
    /// The TX halves do not tell the gate of a handoff
    /// ([`SenderGate::handed_over`]) and keep it here.
    pub(crate) silent: bool,
    /// The backend says that it bounds its handoffs, also where its sockets do not.
    pub(crate) bounds: bool,
    pub(crate) withheld: Vec<Handoff>,
}

/// A gate that is told of no handoff.
struct Silent<'a, G> {
    gate: &'a mut G,
    withheld: Vec<Handoff>,
}

impl<G: SenderGate> SenderGate for Silent<'_, G> {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        self.gate.check(candidate)
    }

    fn handed_over(&mut self, handoff: Handoff) {
        self.withheld.push(handoff);
    }
}

impl Device {
    // Copies, so that a failed assertion does not hold the lock which the
    // drop of the driver takes.
    pub(crate) fn asked(device: &Mutex<Self>) -> usize {
        device.lock().unwrap().asked
    }

    pub(crate) fn polls(device: &Mutex<Self>) -> usize {
        device.lock().unwrap().polls
    }

    pub(crate) fn reads(device: &Mutex<Self>) -> usize {
        device.lock().unwrap().reads
    }

    pub(crate) fn joins(device: &Mutex<Self>) -> usize {
        device.lock().unwrap().joins
    }

    /// The fault that `queue` of `instance` met.
    fn fault_of(&self, instance: InstanceId, queue: TxQueueId) -> Option<RepairFault> {
        let mut faulted = self.faulted.iter();
        let found = faulted.find(|(of, id, _)| (*of, *id) == (instance, queue));
        found.map(|(_, _, fault)| *fault)
    }

    /// The fault of `queue` once its frames took all its slots.
    fn full_of(&self, queue: (InstanceId, TxQueueId)) -> Option<(SlotFault, u16)> {
        let kept = self.kept.iter().find(|kept| kept.queue == queue)?;
        let room = u16::try_from(kept.room).unwrap();
        (kept.taken >= kept.room).then_some((kept.fault, room))
    }

    /// Whether a flush of `queue` meets a send error now, or one that it still
    /// has.
    fn refuses(&mut self, queue: (InstanceId, TxQueueId)) -> bool {
        if self.stopped.contains(&queue) {
            return true;
        }
        let fails = self
            .unreachable
            .is_some_and(|room| self.rooms.contains(&(queue, room)));
        if fails {
            self.unsent += 1;
            self.stopped.push(queue);
        }
        fails
    }

    /// `queue` submitted `frames`.
    fn submitted(&mut self, queue: (InstanceId, TxQueueId), frames: usize) {
        let room = self.rooms.iter().find(|(id, _)| *id == queue);
        if let Some((_, room)) = room
            && let Some((fault, _)) = self.slot_fault.take_if(|(_, of)| of == room)
        {
            self.kept.push(KeptSlots {
                queue,
                fault,
                taken: 0,
                room: usize::from(*room),
            });
        }
        if let Some(kept) = self.kept.iter_mut().find(|kept| kept.queue == queue) {
            kept.taken += frames;
        }
    }

    /// The answer to `call` of an endpoint, unless the sockets give it.
    /// `began` is the time of the first such call.
    fn answer(
        &mut self,
        call: Call,
        began: &mut Option<u64>,
        report: &mut TxReport,
    ) -> Option<Result<Progress, OpenError>> {
        let owed = !self.owed.is_empty();
        let mut writer = report.writer().expect("each call gets an empty report");
        for entry in self.owed.drain(..) {
            writer.push(entry).unwrap();
        }
        if let Some((busy, answer)) = self.busy
            && busy == call
        {
            self.asked += 1;
            // Its bound, so that a test that fails meanwhile still ends.
            if self.asked >= 10_000 {
                return Some(Err(OpenError::BoundExpired));
            }
            return Some(answer.map(|()| Progress::NotYet));
        }
        if let Some(takes) = self.takes {
            let began = *began.get_or_insert(self.now);
            if self.now.saturating_sub(began) < takes {
                self.asked += 1;
                if self.asked >= 10_000 {
                    return Some(Err(OpenError::BoundExpired));
                }
                return Some(Ok(Progress::NotYet));
            }
            if self.expires {
                return Some(Err(OpenError::BoundExpired));
            }
        }
        owed.then_some(Ok(Progress::More))
    }
}

/// An item that a reset or a retirement returns.
pub(crate) fn unsent(token: u64) -> TxEntry {
    unsent_of(NonZeroU64::MIN, token)
}

/// The same of the submission `sequence`.
pub(crate) fn unsent_of(sequence: NonZeroU64, token: u64) -> TxEntry {
    TxEntry {
        ticket: TxTicket::new(SubmissionId::new(
            InstanceId::FIRST,
            BackendEpoch::FIRST,
            0,
            sequence,
        )),
        token: SenderToken::new(token),
        len: 1,
        outcome: TxItemOutcome::Returned {
            reason: ReturnReason::Reset,
        },
        late: false,
    }
}

/// Sockets, scripted ones unless named, behind seats and halves of its own.
pub(crate) struct Local<O: SocketOps = S> {
    sockets: Sockets<O>,
    pub(crate) calls: Calls,
    /// The answer of [`Backend::isolates_paths`].
    pub(crate) isolates: bool,
    /// How often the driver asked for it.
    pub(crate) isolation_asked: std::cell::Cell<u32>,
    /// The interface that every endpoint reports, if not that of its socket.
    pub(crate) interface: Option<u32>,
    /// What becomes of a device binding, if not what the sockets say.
    pub(crate) binding: Option<CapabilityState>,
    /// The seat that does not open.
    pub(crate) refuse: Option<AgentKind>,
    pub(crate) device: Arc<Mutex<Device>>,
    /// The answer of [`Backend::detach_bound`].
    pub(crate) detach_bound: Option<Duration>,
    /// The destinations with a route and the numbers of the interfaces that the
    /// routes leave through, for [`Backend::route_interface`] of a device with
    /// [`Device::interfaces`]. An address of those needs none.
    pub(crate) routes: Vec<(std::net::Ipv4Addr, u32)>,
    /// The answer of [`Backend::etf_supported`], if not that of the sockets.
    pub(crate) etf: Option<bool>,
    /// The answer of [`Backend::backend_counters`].
    pub(crate) counters: Vec<BackendCounter>,
}

impl Local {
    pub(crate) fn new() -> Self {
        Self::over(scripted())
    }
}

impl Local<OsSocket> {
    /// Over the operating system's sockets.
    pub(crate) fn os() -> Self {
        Self::over(Sockets::default())
    }
}

impl<O: SocketOps + Send + 'static> Local<O> {
    fn over(sockets: Sockets<O>) -> Self {
        Self {
            sockets,
            calls: Calls::default(),
            isolates: false,
            isolation_asked: std::cell::Cell::new(0),
            interface: None,
            binding: None,
            refuse: None,
            device: Arc::default(),
            detach_bound: None,
            routes: Vec::new(),
            etf: None,
            counters: Vec::new(),
        }
    }

    /// The number that [`Device::interfaces`] has for `address`.
    fn listed(&self, address: std::net::IpAddr) -> Option<u32> {
        let device = self.device.lock().unwrap();
        let mut known = device.interfaces.iter();
        known
            .find(|(at, _)| *at == address)
            .map(|(_, number)| *number)
    }

    /// The open TX half `tx` as one of this backend.
    pub(crate) fn tx_half(&self, tx: SocketsTx<O>) -> Half<Self> {
        Half::Tx(LocalHalf {
            half: Box::new(tx),
            device: Arc::clone(&self.device),
            calls: Rc::new(self.calls.clone()),
        })
    }

    /// Resets the endpoint of `tx` and `rx` and opens it again with `config`,
    /// as the endpoint table does.
    pub(crate) fn reset_halves(
        &self,
        tx: Half<Self>,
        rx: SocketsRx<O>,
        config: &SocketsConfig,
    ) -> (Half<Self>, SocketsRx<O>) {
        let Half::Tx(tx) = tx else {
            panic!("a TX half");
        };
        let mut endpoint = SocketsEndpoint::join(*tx.half, rx).ok().unwrap();
        let mut report = TxReport::new();
        while endpoint.reset(&mut report).more {
            while report.pop_front().is_some() {}
        }
        let _ = endpoint.reopen(config).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        (self.tx_half(tx), rx)
    }

    fn seats(&self, seats: Seats<Sockets<O>>, request: &EndpointRequest) -> Seats<Self> {
        let mut capabilities = seats.capabilities;
        let address = group_address(request);
        capabilities.interface = self
            .interface
            .or_else(|| self.listed(address))
            .or(capabilities.interface);
        if let Some(binding) = self.binding.filter(|_| request.device.is_some()) {
            capabilities.set_state(Capability::DeviceBinding, binding);
        }
        Seats {
            tx: LocalSeat {
                half: seats.tx,
                device: Arc::clone(&self.device),
                calls: self.calls.clone(),
                refuse: self.refuse == Some(AgentKind::Sender),
            },
            rx: LocalSeat {
                half: seats.rx,
                device: Arc::clone(&self.device),
                calls: self.calls.clone(),
                refuse: self.refuse == Some(AgentKind::Receiver),
            },
            capabilities,
        }
    }
}

impl<O: SocketOps> Drop for Local<O> {
    fn drop(&mut self) {
        self.calls.note(Call::DropBackend);
    }
}

/// The address that `request` has for groups, if it is for some.
fn group_address(request: &EndpointRequest) -> IpAddr {
    match request.multicast.map(|config| config.interface) {
        Some(InterfaceSel::Address(address)) => address.into(),
        _ => request.local.ip(),
    }
}

/// What the table keeps of an endpoint.
pub(crate) struct LocalEndpoint<O: SocketOps> {
    held: SocketsHeld<O>,
    calls: Calls,
    /// When the reset or the retirement of this epoch began.
    began: Option<u64>,
}

impl<O: SocketOps> Drop for LocalEndpoint<O> {
    fn drop(&mut self) {
        self.calls.note(Call::DropEndpoint);
    }
}

impl<O: SocketOps + Send + 'static> Backend for Local<O> {
    const CONTRACT: ContractVersion = ContractVersion::new(1, 1);

    type Endpoint = LocalEndpoint<O>;
    type TxSeat = LocalSeat<SocketsTx<O>>;
    type RxSeat = LocalSeat<SocketsRx<O>>;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Self::Endpoint, Seats<Self>), OpenError> {
        self.calls.note(Call::Open);
        let mut device = self.device.lock().unwrap();
        device.opens.push(request.local.port());
        let (busy, no_group_bind) = (device.busy, device.no_group_bind);
        drop(device);
        if let Some((Call::Open, Err(error))) = busy {
            return Err(error);
        }
        if no_group_bind && request.local.ip().is_multicast() {
            return Err(OpenError::InvalidConfig {
                field: "local",
                value: 0,
            });
        }
        let bare = self.device.lock().unwrap().bare;
        if let Some(on) = request.device
            && bare == Some(on.get())
            && request.local.ip().is_unspecified()
        {
            return Err(OpenError::InvalidConfig {
                field: "device",
                value: u64::from(on.get()),
            });
        }
        let (held, seats) = self.sockets.open(request, instance)?;
        let endpoint = LocalEndpoint {
            held,
            calls: self.calls.clone(),
            began: None,
        };
        Ok((endpoint, self.seats(seats, request)))
    }

    fn join(
        &mut self,
        endpoint: &mut Self::Endpoint,
        tx: Box<SocketsTx<O>>,
        rx: Box<SocketsRx<O>>,
    ) -> Result<(), OpenError> {
        self.calls.note(Call::Join);
        let mut device = self.device.lock().unwrap();
        device.joins += 1;
        if let Some((Call::Join, answer)) = device.busy {
            return answer;
        }
        drop(device);
        self.sockets.join(&mut endpoint.held, tx, rx)
    }

    fn reset(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.calls.note(Call::Reset);
        let mut device = self.device.lock().unwrap();
        if let Some(answer) = device.answer(Call::Reset, &mut endpoint.began, report) {
            return answer;
        }
        drop(device);
        self.sockets.reset(&mut endpoint.held, report)
    }

    fn reopen(
        &mut self,
        endpoint: &mut Self::Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        self.calls.note(Call::Reopen);
        endpoint.began = None;
        let mut device = self.device.lock().unwrap();
        if let Some((Call::Reopen, Err(error))) = device.busy {
            device.asked += 1;
            return Err(error);
        }
        if device.taken == Some(group_address(request)) {
            return Err(OpenError::Os {
                operation: "bind",
                errno: Errno::ADDRINUSE.raw(),
            });
        }
        drop(device);
        let seats = self.sockets.reopen(&mut endpoint.held, request)?;
        Ok(self.seats(seats, request))
    }

    fn retire(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.calls.note(Call::Retire);
        let mut device = self.device.lock().unwrap();
        if let Some(answer) = device.answer(Call::Retire, &mut endpoint.began, report) {
            return answer;
        }
        drop(device);
        self.sockets.retire(&mut endpoint.held, report)
    }

    fn poll(&mut self, now: u64) -> bool {
        self.calls.note(Call::Poll);
        let mut device = self.device.lock().unwrap();
        device.polls += 1;
        device.now = now;
        !device.ended
    }

    fn detach_bound(&self) -> Option<Duration> {
        self.detach_bound
    }

    /// Not when the halves keep their handoffs to themselves.
    fn supports_managed_guards(&self) -> bool {
        let device = self.device.lock().unwrap();
        device.bounds || (self.sockets.supports_managed_guards() && !device.silent)
    }

    fn isolates_paths(&self) -> bool {
        self.isolation_asked.set(self.isolation_asked.get() + 1);
        self.isolates
    }

    fn owns_address(&self, address: std::net::IpAddr) -> bool {
        if self.device.lock().unwrap().interfaces.is_empty() {
            return O::owns_address(address);
        }
        self.listed(address).is_some()
    }

    fn interface_index(&self, address: std::net::IpAddr) -> Option<u32> {
        if self.device.lock().unwrap().interfaces.is_empty() {
            return O::interface_index(address);
        }
        self.listed(address)
    }

    fn on_interface(&self, interface: u32, address: std::net::IpAddr) -> Option<OnInterface> {
        let mut device = self.device.lock().unwrap();
        device.looks.push((interface, address));
        if !device.tells {
            return None;
        }
        let mut known = device.interfaces.iter();
        let exists = known.any(|(_, number)| *number == interface);
        let has = device.interfaces.contains(&(address, interface));
        let mut known = device.interfaces.iter();
        let elsewhere = known.any(|(at, _)| *at == address);
        Some(match (exists, has) {
            (false, _) => OnInterface::No,
            (_, true) => OnInterface::Yes,
            _ if address.is_unspecified() => OnInterface::Yes,
            _ if elsewhere => OnInterface::No,
            _ => OnInterface::Nowhere,
        })
    }

    fn has_address(&self, interface: u32) -> Option<bool> {
        let mut device = self.device.lock().unwrap();
        device.asked_address.push(interface);
        device.answers.then_some(device.bare != Some(interface))
    }

    fn route_interface(&self, target: std::net::IpAddr) -> Option<u32> {
        if self.device.lock().unwrap().interfaces.is_empty() {
            return O::route_interface(target);
        }
        let route = self.routes.iter().find(|(to, _)| *to == target);
        route.map(|(_, at)| *at).or_else(|| self.listed(target))
    }

    fn etf_supported(&self) -> bool {
        self.etf.unwrap_or_else(O::etf_supported)
    }

    fn backend_counters(&self) -> Vec<BackendCounter> {
        self.counters.clone()
    }

    fn read_backend_counters(&mut self, values: &mut [u64]) {
        self.calls.note(Call::ReadCounters);
        let retired = !self.calls.threads(Call::Retire).is_empty();
        let mut device = self.device.lock().unwrap();
        device.reads += 1;
        device.read_after_retire = retired;
        device.found.clear();
        device.found.extend_from_slice(values);
        let panics = std::mem::take(&mut device.read_panics);
        for (place, value) in values.iter_mut().zip(&device.values) {
            if let Some(value) = value {
                *place = *value;
            }
        }
        // Not with the lock held, which the drop of the driver takes.
        drop(device);
        assert!(!panics, "the read of the counters panics");
    }
}

pub(crate) struct LocalSeat<H> {
    half: Box<H>,
    device: Arc<Mutex<Device>>,
    calls: Calls,
    refuse: bool,
}

/// An open half. Its `Rc` keeps it on the thread that opened it, which the
/// compiler checks wherever an agent holds one.
pub(crate) struct LocalHalf<H> {
    half: Box<H>,
    device: Arc<Mutex<Device>>,
    calls: Rc<Calls>,
}

/// The agent that holds a half.
pub(crate) trait Side: Send + 'static {
    const AGENT: AgentKind;
}

impl<O: SocketOps + Send + 'static> Side for SocketsTx<O> {
    const AGENT: AgentKind = AgentKind::Sender;
}

impl<O: SocketOps + Send + 'static> Side for SocketsRx<O> {
    const AGENT: AgentKind = AgentKind::Receiver;
}

impl<H: Side> Seat for LocalSeat<H> {
    type Half = LocalHalf<H>;
    type Back = Box<H>;

    fn open(self) -> Result<LocalHalf<H>, OpenError> {
        self.calls.note(Call::OpenSeat(H::AGENT));
        if self.refuse {
            return Err(REFUSED);
        }
        Ok(LocalHalf {
            half: self.half,
            device: self.device,
            calls: Rc::new(self.calls),
        })
    }

    fn close(half: LocalHalf<H>) -> Box<H> {
        half.calls.note(Call::Close(H::AGENT));
        half.half
    }
}

impl<O: SocketOps + Send + 'static> LocalHalf<SocketsTx<O>> {
    fn fault_of(&self, queue: TxQueueId) -> Option<RepairFault> {
        let instance = self.half.capabilities().instance;
        self.device.lock().unwrap().fault_of(instance, queue)
    }

    /// Only a reset clears what `queue` met.
    fn needs_reset(&self, queue: TxQueueId) -> bool {
        self.fault_of(queue).is_some_and(RepairFault::needs_reset)
            || self
                .full_of(queue)
                .is_some_and(|(fault, _)| fault == SlotFault::Held)
    }

    /// A flush whose socket would block once the gate was asked.
    fn blocked<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        let outcome = self.used().flush(request, &mut Asks(gate), report);
        let denied = report.pop_front().unwrap();
        let entry = TxEntry {
            outcome: TxItemOutcome::Pending {
                cause: PendingCause::WouldBlock,
            },
            ..denied
        };
        report.writer().unwrap().push(entry).unwrap();
        outcome
    }

    fn full_of(&self, queue: TxQueueId) -> Option<(SlotFault, u16)> {
        let instance = self.half.capabilities().instance;
        self.device.lock().unwrap().full_of((instance, queue))
    }

    /// The fault that the next flush of `queue` meets, once.
    fn next_fault(&self, queue: TxQueueId) -> Option<RepairFault> {
        let instance = self.half.capabilities().instance;
        let mut device = self.device.lock().unwrap();
        if !device.repairs.contains(&(instance, queue)) {
            return None;
        }
        let fault = device.repair_fault?;
        if !device.again {
            device.repair_fault = None;
        }
        device.faulted.push((instance, queue, fault));
        Some(fault)
    }
}

impl<H: Side> LocalHalf<H> {
    fn used(&mut self) -> &mut H {
        self.calls.note(Call::Use(H::AGENT));
        &mut self.half
    }
}

impl<O: SocketOps + Send + 'static> TxBackend for LocalHalf<SocketsTx<O>> {
    type Frame<'a> = <SocketsTx<O> as TxBackend>::Frame<'a>;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Self::Frame<'_>, ClaimError> {
        if self.fault_of(queue).is_some_and(RepairFault::takes_none) {
            return Err(ClaimError::QueueFull { max_pending: 1 });
        }
        if let Some((_, max_pending)) = self.full_of(queue) {
            return Err(ClaimError::QueueFull { max_pending });
        }
        self.used().claim_tx(queue, len)
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        self.device.lock().unwrap().order.push(Call::Flush);
        let mut outcome = FlushOutcome {
            submitted: 0,
            bytes: 0,
            spent: Spent::default(),
            stop: FlushStop::Queue(QueueError::NeedsReset),
        };
        if self.needs_reset(request.queue) {
            return outcome;
        }
        if self.fault_of(request.queue) == Some(RepairFault::Blocked) {
            return self.blocked(request, gate, report);
        }
        let fault = self.next_fault(request.queue);
        if fault == Some(RepairFault::Blocked) {
            return self.blocked(request, gate, report);
        }
        if fault == Some(RepairFault::Unknown) {
            let _ = self.used().flush(request, &mut Asks(gate), report);
            let entry = TxEntry {
                outcome: TxItemOutcome::Unknown,
                ..report.pop_front().unwrap()
            };
            let mut taken = TxReport::new();
            let _ = self
                .used()
                .cancel_pending(request.queue, &mut taken)
                .unwrap();
            report.writer().unwrap().push(entry).unwrap();
            outcome.stop = FlushStop::Exposed;
            return outcome;
        }
        if fault.is_some_and(RepairFault::closes) {
            let mut device = self.device.lock().unwrap();
            let word = device.closes.take();
            assert!(word.is_some() || device.again, "{fault:?}: no guard");
            if let Some(word) = word {
                let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
            }
        }
        let queue = (self.half.capabilities().instance, request.queue);
        if self.device.lock().unwrap().refuses(queue) {
            outcome.stop =
                FlushStop::Faulted(karyos_io::backend::SendError::Unreachable { errno: 101 });
            return outcome;
        }
        let silent = self.device.lock().unwrap().silent;
        let (flushed, withheld) = if silent {
            let mut gate = Silent {
                gate,
                withheld: Vec::new(),
            };
            let flushed = self.used().flush(request, &mut gate, report);
            (flushed, gate.withheld)
        } else {
            (self.used().flush(request, gate, report), Vec::new())
        };
        if fault.is_some_and(RepairFault::closes) {
            let mut device = self.device.lock().unwrap();
            let applied = device.cell.as_ref().map(|cell| cell.try_read().unwrap());
            device.applied.extend(applied);
        }
        if let Some(fault @ (RepairFault::Missing | RepairFault::Stray | RepairFault::Twice)) =
            fault
        {
            let sent = report.pop_front().unwrap();
            let returned = unsent(0);
            let mut writer = report.writer().unwrap();
            match fault {
                RepairFault::Stray => writer.push(returned).unwrap(),
                RepairFault::Twice => {
                    writer.push(sent).unwrap();
                    let outcome = returned.outcome;
                    writer.push(TxEntry { outcome, ..sent }).unwrap();
                }
                _ => {}
            }
        }
        if let Some(
            fault @ (RepairFault::DeniedSent | RepairFault::DeniedTwice | RepairFault::DeniedStray),
        ) = fault
        {
            let denied = report.pop_front().unwrap();
            let sent = TxEntry {
                outcome: TxItemOutcome::Submitted {
                    release: karyos_io::backend::Release::AtSubmission,
                },
                ..denied
            };
            let mut writer = report.writer().unwrap();
            match fault {
                RepairFault::DeniedStray => writer.push(unsent(0)).unwrap(),
                RepairFault::DeniedTwice => {
                    writer.push(denied).unwrap();
                    writer.push(sent).unwrap();
                }
                _ => writer.push(sent).unwrap(),
            }
        }
        let mut device = self.device.lock().unwrap();
        device.withheld.extend(withheld);
        device.submitted(queue, usize::from(flushed.submitted));
        flushed
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut H,
    ) -> CompletionOutcome {
        let instance = self.half.capabilities().instance;
        let mut outcome = self.used().poll_completions(budget, handler);
        let mut device = self.device.lock().unwrap();
        device.completed.push((instance, budget));
        device.works = false;
        device.order.push(Call::PollCompletions);
        if device.landed {
            device.in_flight = false;
        }
        outcome.spent = std::mem::take(&mut device.spends);
        for event in device.events.drain(..) {
            handler.event(event);
            outcome.events += 1;
        }
        outcome
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.used().cancel_pending(queue, report)
    }
}

impl<O: SocketOps + Send + 'static> TxHalf for LocalHalf<SocketsTx<O>> {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.half.capabilities()
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.calls.note(Call::Use(AgentKind::Sender));
        self.half.failure()
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        self.used().add_route(destination)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        self.used().remove_route(route)
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        let queue = self.used().open_queue(config)?;
        let opened = (self.half.capabilities().instance, queue);
        let mut device = self.device.lock().unwrap();
        match config.max_pending {
            NonZeroU16::MIN => device.repairs.push(opened),
            room => device.rooms.push((opened, room.get())),
        }
        drop(device);
        Ok(queue)
    }

    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        if self.device.lock().unwrap().in_flight {
            return Ok(CancelOutcome {
                returned: 0,
                more: true,
            });
        }
        self.used().close_queue(queue, report)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        if self.needs_reset(queue) {
            return Err(QueueError::NeedsReset);
        }
        let retried = (self.half.capabilities().instance, queue);
        let mut device = self.device.lock().unwrap();
        device.stopped.retain(|stopped| *stopped != retried);
        drop(device);
        self.used().retry_queue(queue)
    }
}

impl<O: SocketOps + Send + 'static> RxBackend for LocalHalf<SocketsRx<O>> {
    fn poll_rx<H: RxHandler>(&mut self, budget: Budget, handler: &mut H) -> RxOutcome {
        self.used().poll_rx(budget, handler)
    }
}

impl<O: SocketOps + Send + 'static> RxHalf for LocalHalf<SocketsRx<O>> {
    fn capabilities(&self) -> &CapabilitySnapshot {
        self.half.capabilities()
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.half.failure()
    }

    fn max_datagram(&self) -> u16 {
        self.half.max_datagram()
    }

    fn shared_recv_failed(&mut self, errno: Errno) {
        self.used().shared_recv_failed(errno);
    }
}

fn request() -> EndpointRequest {
    EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 4001)))
}

/// The agents and the table over one `Local`.
struct Rig {
    /// `None` while a runner has them.
    agents: Option<(NetworkAgents<Local>, NetworkHalves<Local>)>,
    links: AgentLinks<Local>,
    endpoints: Endpoints<Local>,
}

impl Rig {
    fn new(backend: Local) -> Self {
        Self::with(backend, AgentConfig::default())
    }

    fn with(backend: Local, config: AgentConfig) -> Self {
        let config = AgentConfig {
            stop_timeout: Duration::from_secs(30),
            ..config
        };
        let (agents, links) = network_agents(config).unwrap();
        let halves = NetworkHalves::for_agents(&agents);
        Self {
            agents: Some((agents, halves)),
            links,
            endpoints: Endpoints::new(&config, backend),
        }
    }

    /// Opens an endpoint; returns it and what sees its descriptors.
    fn open(&mut self) -> (EndpointId, S) {
        let socket = S::new();
        let observer = socket.observer();
        let opened = self.endpoints.open_over(&self.links, request(), socket);
        (opened.unwrap(), observer)
    }

    /// Opens an endpoint once `agent` has made room: nothing is owed to it.
    fn open_after(&mut self, agent: AgentKind) {
        self.work(agent);
        self.open();
    }

    /// Drives everything until the next event of the table that is not a
    /// failed half.
    fn next(&mut self) -> EndpointEvent {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some((agents, halves)) = &mut self.agents {
                agents.do_work(halves, 0).unwrap();
            }
            let mut seen = Vec::new();
            self.endpoints
                .poll(&self.links, 0, |event| seen.push(event), |_| {});
            seen.retain(|event| !matches!(event, EndpointEvent::HalfFailed { .. }));
            if let Some(event) = seen.pop() {
                assert!(seen.is_empty(), "{seen:?}");
                return event;
            }
            std::thread::yield_now();
        }
        panic!("no event");
    }

    /// One cycle of the agents and the table at `now`, and its events.
    fn turn(&mut self, now: u64) -> Vec<EndpointEvent> {
        let (agents, halves) = self.agents.as_mut().unwrap();
        agents.do_work(halves, now).unwrap();
        self.poll(now)
    }

    /// One cycle of `agent` alone.
    fn work(&mut self, agent: AgentKind) {
        let (agents, halves) = self.agents.as_mut().unwrap();
        match agent {
            AgentKind::Sender => agents.sender.do_work(&mut halves.sender, 0).unwrap(),
            AgentKind::Receiver => agents.receiver.do_work(&mut halves.receiver, 0).unwrap(),
        };
    }

    /// One poll of the table at `now`, and its events; the agents rest.
    fn poll(&mut self, now: u64) -> Vec<EndpointEvent> {
        let mut events = Vec::new();
        self.endpoints
            .poll(&self.links, now, |event| events.push(event), |_| {});
        events
    }

    /// Resets or retires `id`.
    fn ask(&mut self, call: Call, id: EndpointId) -> Result<(), EndpointError> {
        match call {
            Call::Reset => self.endpoints.reset(&self.links, id),
            Call::Retire => self.endpoints.retire(&self.links, id),
            other => panic!("{other:?}"),
        }
    }

    /// Stops the agents of this thread and reclaims; returns how many
    /// endpoints retired.
    fn stop(&mut self) -> usize {
        self.stop_by(|| 0)
    }

    /// [`Self::stop`] with the clock of the stop.
    fn stop_by(&mut self, clock: impl FnMut() -> u64) -> usize {
        self.stop_events(clock).0
    }

    /// [`Self::stop_by`], with the events too.
    fn stop_events(&mut self, clock: impl FnMut() -> u64) -> (usize, Vec<EndpointEvent>) {
        self.links.sender.request_stop();
        self.links.receiver.request_stop();
        let (agents, mut halves) = self.agents.take().unwrap();
        let halves = halves.take_halves();
        let mut events = Vec::new();
        let retired = self
            .endpoints
            .reclaim(&self.links, agents, halves, clock, |event| {
                events.push(event)
            });
        (retired, events)
    }
}

/// In every mode, over an open, a reset and a stop: a seat opens on the thread
/// of its agent, which is the only one that uses and closes the half, and the
/// endpoint itself stays on the conductor's.
#[test]
fn each_call_is_made_on_its_own_thread() {
    for mode in MODES {
        let backend = Local::new();
        let calls = backend.calls.clone();
        let mut rig = Rig::new(backend);
        let config = AgentConfig {
            stop_timeout: Duration::from_secs(30),
            ..AgentConfig::default()
        };
        let runner = (mode != ThreadingMode::Shared).then(|| {
            let (agents, _) = rig.agents.take().unwrap();
            AgentRunner::start(mode, agents, config, YieldThenSleep::default).unwrap()
        });
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id), "{mode:?}");
        rig.endpoints.reset(&rig.links, id).unwrap();
        let reopened = EndpointEvent::Reopened {
            endpoint: id,
            returned: 0,
        };
        assert_eq!(rig.next(), reopened, "{mode:?}");

        let here = std::thread::current().id();
        let of_agents = [AgentKind::Sender, AgentKind::Receiver]
            .map(|agent| (agent, thread_of(runner.as_ref(), agent)));
        let retired = if let Some(runner) = runner {
            let mut stopped = runner.stop();
            let halves = std::mem::take(&mut stopped.halves);
            let agents = stopped.into_agents().unwrap();
            rig.endpoints
                .reclaim(&rig.links, agents, halves, || 0, |_| {})
        } else {
            rig.stop()
        };
        assert_eq!(retired, 1, "{mode:?}");
        assert_eq!(observer.live_descriptors(), 0, "{mode:?}");
        for call in [
            Call::Open,
            Call::Join,
            Call::Reset,
            Call::Reopen,
            Call::Retire,
        ] {
            assert_eq!(calls.threads(call), [here], "{mode:?} {call:?}");
        }
        for (agent, thread) in of_agents {
            assert_eq!(thread == here, mode == ThreadingMode::Shared);
            for call in [Call::OpenSeat(agent), Call::Use(agent), Call::Close(agent)] {
                assert_eq!(calls.threads(call), [thread], "{mode:?} {call:?}");
            }
        }
    }
}

/// A seat that does not open fails its endpoint once, with the error of the
/// backend, and the other half closes too.
#[test]
fn a_seat_that_does_not_open_fails_the_endpoint() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let mut backend = Local::new();
        backend.refuse = Some(agent);
        let calls = backend.calls.clone();
        let mut rig = Rig::new(backend);
        let (id, observer) = rig.open();
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Open(REFUSED),
        };
        assert_eq!(rig.next(), failed, "{agent:?}");
        assert!(rig.endpoints.is_empty(), "{agent:?}");
        assert_eq!(observer.live_descriptors(), 0, "{agent:?}");
        assert!(calls.threads(Call::Close(agent)).is_empty(), "{agent:?}");
        assert!(calls.threads(Call::Join).is_empty(), "{agent:?}");
        assert_eq!(rig.stop(), 0, "{agent:?}");
    }
}

/// A reset or a retirement that answers `NotYet` (ADR-0145 rule 5): what it
/// reported with that answer comes at once, it is asked again only in the next
/// cycle, the entry is busy and keeps its address meanwhile, and the event at
/// the end counts the items of every cycle.
#[test]
fn a_busy_endpoint_is_asked_again_in_the_next_cycle() {
    for call in [Call::Reset, Call::Retire] {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let mut rig = Rig::new(backend);
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        let at = rig.endpoints.local_address(id).unwrap();
        *device.lock().unwrap() = Device {
            busy: Some((call, Ok(()))),
            owed: vec![unsent(1), unsent(2)],
            ..Device::default()
        };
        rig.ask(call, id).unwrap();
        let returned = |token| EndpointEvent::Returned {
            endpoint: id,
            entry: unsent(token),
        };
        assert_eq!(rig.turn(0), [returned(1), returned(2)], "{call:?}");
        for asked in 1..4 {
            assert_eq!(Device::asked(&device), asked, "{call:?}");
            assert!(rig.endpoints.reserved(at, None), "{call:?}");
            for other in [Call::Reset, Call::Retire] {
                assert_eq!(rig.ask(other, id), Err(EndpointError::Busy(id)));
            }
            assert_eq!(rig.turn(0), [], "{call:?}");
        }
        *device.lock().unwrap() = Device {
            owed: vec![unsent(3)],
            ..Device::default()
        };
        let mut events = rig.turn(0);
        if call == Call::Reset {
            assert_eq!(events, [returned(3)]);
            events.push(rig.next());
        }
        let last = match call {
            Call::Reset => EndpointEvent::Reopened {
                endpoint: id,
                returned: 3,
            },
            _ => EndpointEvent::Retired {
                endpoint: id,
                returned: 3,
            },
        };
        assert_eq!(events, [returned(3), last], "{call:?}");
        assert!(!rig.endpoints.reserved(at, None), "{call:?}");
        assert_eq!(rig.stop(), usize::from(call == Call::Reset), "{call:?}");
        assert_eq!(observer.live_descriptors(), 0, "{call:?}");
    }
}

/// A reset reports what was never sent and what may have been sent, and the
/// event at its end counts both. A frame whose release the backend saw is in no
/// report and in no count.
#[test]
fn a_reset_counts_the_items_that_it_reports() {
    let unknown = TxEntry {
        outcome: TxItemOutcome::Unknown,
        ..unsent(2)
    };
    for owed in [vec![], vec![unknown], vec![unsent(1), unknown]] {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let mut rig = Rig::new(backend);
        let (id, _observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        device.lock().unwrap().owed.clone_from(&owed);
        rig.ask(Call::Reset, id).unwrap();
        let mut events = rig.turn(0);
        events.push(rig.next());
        let mut expected: Vec<_> = owed
            .iter()
            .map(|&entry| EndpointEvent::Returned {
                endpoint: id,
                entry,
            })
            .collect();
        expected.push(EndpointEvent::Reopened {
            endpoint: id,
            returned: u32::try_from(owed.len()).unwrap(),
        });
        assert_eq!(events, expected);
    }
}

/// A reopen that finds no free queue is not tried again, as one that finds its
/// address in use is: the endpoint fails at once.
#[test]
fn a_reopen_without_a_free_queue_fails_the_endpoint() {
    let backend = Local::new();
    let (device, calls) = (Arc::clone(&backend.device), backend.calls.clone());
    let mut rig = Rig::new(backend);
    let (id, observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    device.lock().unwrap().busy = Some((Call::Reopen, Err(OpenError::NoCapacity)));
    rig.ask(Call::Reset, id).unwrap();
    let failed = EndpointEvent::Failed {
        endpoint: id,
        error: EndpointError::Open(OpenError::NoCapacity),
    };
    assert_eq!(rig.next(), failed);
    assert_eq!(calls.threads(Call::Reopen).len(), 1);
    assert_eq!(rig.endpoints.counters().reopens_waited, 0);
    assert!(rig.endpoints.is_empty());
    assert_eq!(observer.live_descriptors(), 0);
}

/// The bound of a wait is the backend's: its error fails the endpoint for good,
/// also some cycles after the first `NotYet`.
#[test]
fn a_busy_endpoint_past_the_bound_of_its_backend_fails() {
    for call in [Call::Reset, Call::Retire] {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let mut rig = Rig::new(backend);
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        device.lock().unwrap().busy = Some((call, Ok(())));
        rig.ask(call, id).unwrap();
        for _ in 0..3 {
            assert_eq!(rig.turn(0), [], "{call:?}");
        }
        device.lock().unwrap().busy = Some((call, Err(OpenError::BoundExpired)));
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Drain(OpenError::BoundExpired),
        };
        assert_eq!(rig.turn(0), [failed], "{call:?}");
        assert!(rig.endpoints.is_empty(), "{call:?}");
        assert_eq!(rig.endpoints.counters().failed, 1);
        assert_eq!(observer.live_descriptors(), 0, "{call:?}");
    }
}

/// A half that stays out past the bound of the backend fails the endpoint
/// (ADR-0145 rule 6). The time between polls counts, but not a step back, nor
/// the time before the first poll that finds the half out. What the half gives
/// back later is dropped.
#[test]
fn a_half_that_stays_out_fails_the_endpoint_at_the_bound() {
    let bound = Duration::from_nanos(100);
    for call in [Call::Reset, Call::Retire] {
        for agent in [AgentKind::Sender, AgentKind::Receiver] {
            let mut backend = Local::new();
            backend.detach_bound = Some(bound);
            let calls = backend.calls.clone();
            let mut rig = Rig::new(backend);
            let (id, observer) = rig.open();
            assert_eq!(rig.next(), EndpointEvent::Opened(id));
            let at = rig.endpoints.local_address(id).unwrap();
            rig.ask(call, id).unwrap();
            if agent == AgentKind::Receiver {
                let (agents, halves) = rig.agents.as_mut().unwrap();
                agents.sender.do_work(&mut halves.sender, 0).unwrap();
            }
            for now in [1000, 900, 950, 999] {
                assert_eq!(rig.poll(now), [], "{call:?} {agent:?} {now}");
                assert!(rig.endpoints.reserved(at, None));
            }
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::DetachBound { agent, bound },
            };
            assert_eq!(rig.poll(1000), [failed], "{call:?} {agent:?}");
            assert!(rig.endpoints.is_empty());
            assert!(!rig.endpoints.reserved(at, None));
            assert!(rig.endpoints.vacated(at, 1000), "a new add may try again");
            assert_ne!(observer.live_descriptors(), 0, "a half is still open");
            assert_eq!(rig.turn(1000), [], "late");
            assert_eq!(observer.live_descriptors(), 0, "{call:?} {agent:?}");
            assert!(calls.threads(Call::Join).is_empty(), "{call:?} {agent:?}");
        }
    }
}

/// Halves that came back are served before the bound is checked, however late
/// the poll is. Without a bound the table waits for as long as it takes.
#[test]
fn a_late_poll_serves_the_halves_that_came_back() {
    for bound in [Some(Duration::from_nanos(100)), None] {
        let mut backend = Local::new();
        backend.detach_bound = bound;
        let mut rig = Rig::new(backend);
        let (id, _observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        rig.ask(Call::Retire, id).unwrap();
        assert_eq!(rig.poll(1000), [], "{bound:?}");
        if bound.is_none() {
            assert_eq!(rig.poll(u64::MAX - 1), []);
        }
        let retired = EndpointEvent::Retired {
            endpoint: id,
            returned: 0,
        };
        assert_eq!(rig.turn(u64::MAX), [retired], "{bound:?}");
    }
}

/// A bound of zero gives a half until the poll after the first that finds it
/// out.
#[test]
fn a_bound_of_zero_ends_at_the_second_poll() {
    for back in [true, false] {
        let mut backend = Local::new();
        backend.detach_bound = Some(Duration::ZERO);
        let mut rig = Rig::new(backend);
        let (id, _observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        rig.ask(Call::Retire, id).unwrap();
        assert_eq!(rig.poll(0), []);
        let events = if back { rig.turn(0) } else { rig.poll(0) };
        assert_eq!(events.len(), 1);
        assert_eq!(matches!(events[0], EndpointEvent::Retired { .. }), back);
    }
}

/// With agents that run between two polls a bound of zero never ends a wait
/// that the table itself began in a poll: a reset that an agent asked for, and
/// the other half of an endpoint whose seat did not open.
#[test]
fn a_bound_of_zero_gives_the_agents_their_turn() {
    let mut backend = Local::new();
    backend.detach_bound = Some(Duration::ZERO);
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    assert!(rig.links.sender.post_event(AgentEvent::ResetRequested {
        endpoint: id,
        standing: None,
    }));
    let reopened = EndpointEvent::Reopened {
        endpoint: id,
        returned: 0,
    };
    assert_eq!(rig.next(), reopened);
    assert_eq!(rig.endpoints.counters().resets, 1);

    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let mut backend = Local::new();
        backend.detach_bound = Some(Duration::ZERO);
        backend.refuse = Some(agent);
        let mut rig = Rig::new(backend);
        let (id, observer) = rig.open();
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Open(REFUSED),
        };
        assert_eq!(rig.next(), failed);
        assert_eq!(observer.live_descriptors(), 0, "{agent:?}: closed before");
    }
}

/// Rings with room for two commands, of which `fill` leaves none.
fn small() -> AgentConfig {
    AgentConfig {
        command_capacity: 2,
        ..AgentConfig::default()
    }
}

fn fill(rig: &Rig, agent: AgentKind) {
    let link = match agent {
        AgentKind::Sender => &rig.links.sender,
        AgentKind::Receiver => &rig.links.receiver,
    };
    for token in [1, 2] {
        link.ping(token).unwrap();
    }
}

const BOUND: Duration = Duration::from_nanos(100);

const AGENTS: [(AgentKind, AgentKind); 2] = [
    (AgentKind::Sender, AgentKind::Receiver),
    (AgentKind::Receiver, AgentKind::Sender),
];

/// The other half of a failing endpoint has the bound also while its agent's
/// command ring is full. The agent gets the call once there is room, also when
/// the endpoint is gone by then; until then no other endpoint opens.
#[test]
fn a_full_ring_does_not_stop_the_bound_of_a_failing_endpoint() {
    for (refuses, late) in AGENTS {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        backend.refuse = Some(refuses);
        let mut rig = Rig::with(backend, small());
        let (id, observer) = rig.open();
        rig.work(refuses);
        rig.work(late);
        fill(&rig, late);
        for now in [0, 99] {
            assert_eq!(rig.poll(now), [], "{now}");
            assert!(rig.endpoints.is_failing(id));
        }
        let overdue = EndpointEvent::HalfOverdue {
            endpoint: id,
            agent: late,
            bound: BOUND,
        };
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Open(REFUSED),
        };
        assert_eq!(rig.poll(100), [overdue, failed], "{late:?}");
        assert!(rig.endpoints.is_empty());
        let opened = rig
            .endpoints
            .open_over(&rig.links, request(), S::new())
            .unwrap_err();
        assert_eq!(opened, EndpointError::Agent(AgentError::Busy(late)));
        rig.work(late);
        assert_ne!(observer.live_descriptors(), 0, "no call yet");
        let opened = rig
            .endpoints
            .open_over(&rig.links, request(), S::new())
            .unwrap_err();
        let busy = EndpointError::Agent(AgentError::Busy(late));
        assert_eq!(opened, busy, "room, but the call comes first");
        assert_eq!(rig.poll(100), []);
        rig.work(late);
        assert_eq!(rig.poll(100), []);
        assert_eq!(observer.live_descriptors(), 0, "{late:?}: called back");
        rig.open();
    }
}

/// Room in the ring shows that the agent works, so from the call on it has the
/// whole bound, also one of zero.
#[test]
fn a_call_that_waited_for_room_has_the_whole_bound() {
    for (bound, before) in [(BOUND, 99), (Duration::ZERO, 0)] {
        let mut backend = Local::new();
        backend.detach_bound = Some(bound);
        backend.refuse = Some(AgentKind::Receiver);
        let mut rig = Rig::with(backend, small());
        let (id, observer) = rig.open();
        rig.work(AgentKind::Receiver);
        rig.work(AgentKind::Sender);
        fill(&rig, AgentKind::Sender);
        assert_eq!(rig.poll(0), []);
        rig.work(AgentKind::Sender);
        assert_eq!(rig.poll(before), [], "the call goes out");
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Open(REFUSED),
        };
        assert_eq!(rig.turn(before + 99), [failed]);
        assert_eq!(observer.live_descriptors(), 0);
    }
}

/// An agent that answers its `Attach` works, so from the answer on it has the
/// whole bound for the call that is in its ring, also one of zero. The conductor
/// can have been held up for the bound meanwhile.
#[test]
fn an_answer_to_the_attach_starts_the_bound_again() {
    for (refuses, late) in AGENTS {
        for (bound, held_up) in [(BOUND, 100), (Duration::ZERO, 0)] {
            for hangs in [false, true] {
                let mut backend = Local::new();
                backend.detach_bound = Some(bound);
                backend.refuse = Some(refuses);
                // The answer and the closed half come in two cycles.
                let config = AgentConfig {
                    command_budget: 1,
                    ..AgentConfig::default()
                };
                let mut rig = Rig::with(backend, config);
                let (id, observer) = rig.open();
                rig.work(refuses);
                assert_eq!(rig.poll(0), [], "the call goes out");
                rig.work(late);
                assert_eq!(rig.poll(held_up), [], "{late:?} {bound:?}");
                let failed = EndpointEvent::Failed {
                    endpoint: id,
                    error: EndpointError::Open(REFUSED),
                };
                if hangs {
                    let overdue = EndpointEvent::HalfOverdue {
                        endpoint: id,
                        agent: late,
                        bound,
                    };
                    assert_eq!(rig.poll(2 * held_up), [overdue, failed]);
                } else {
                    rig.work(late);
                    assert_eq!(rig.poll(2 * held_up), [failed], "{late:?} {bound:?}");
                    assert_eq!(observer.live_descriptors(), 0);
                }
            }
        }
    }
}

/// The same for an endpoint that has to come back while an agent has not
/// answered: once it has, the call goes out with the whole bound, and the
/// endpoint resets or retires as usual.
#[test]
fn a_call_that_waited_for_the_attach_has_the_whole_bound() {
    for call in [Call::Reset, Call::Retire] {
        for (late, other) in AGENTS {
            for (bound, held_up) in [(BOUND, 100), (Duration::ZERO, 0)] {
                let what = format!("{call:?} {late:?} {bound:?}");
                let mut backend = Local::new();
                backend.detach_bound = Some(bound);
                let mut rig = Rig::new(backend);
                let (id, _observer) = rig.open();
                rig.work(other);
                want(&mut rig, call, id, true);
                assert_eq!(rig.poll(0), [], "{what}");
                want(&mut rig, call, id, false);
                rig.work(late);
                assert_eq!(rig.poll(held_up), [EndpointEvent::Opened(id)], "{what}");
                if call == Call::Retire {
                    rig.ask(call, id).unwrap();
                }
                assert_eq!(rig.poll(held_up), [], "{what}: the call is out");
                let events = rig.turn(2 * held_up);
                if call == Call::Retire {
                    let retired = EndpointEvent::Retired {
                        endpoint: id,
                        returned: 0,
                    };
                    assert_eq!(events, [retired], "{what}");
                } else {
                    assert_eq!(events, [], "{what}");
                    let reopened = EndpointEvent::Reopened {
                        endpoint: id,
                        returned: 0,
                    };
                    assert_eq!(rig.next(), reopened, "{what}");
                }
            }
        }
    }
}

/// Each agent has its own count: one that made room does not leave its time to
/// the other, whose ring is full only now.
#[test]
fn each_agent_has_its_own_count() {
    for (first, second) in AGENTS {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let mut rig = Rig::with(backend, small());
        let (id, _observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        fill(&rig, first);
        for now in [0, 99] {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(now), [], "{first:?}");
        }
        rig.work(first);
        fill(&rig, second);
        for now in [100, 199] {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(now), [], "{second:?} {now}");
        }
        rig.ask(Call::Retire, id).unwrap_err();
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::DetachBound {
                agent: second,
                bound: BOUND,
            },
        };
        assert_eq!(rig.poll(200), [failed]);
    }
}

/// The bound holds for the other half of an endpoint whose seat did not open,
/// also while its agent has not answered the seat. The endpoint reports the
/// late half once, and why it failed first. A seat that opens later is closed
/// at once.
#[test]
fn the_other_half_of_a_failing_endpoint_has_the_bound() {
    for (refuses, late) in AGENTS {
        for answers in [true, false] {
            let mut backend = Local::new();
            backend.detach_bound = Some(BOUND);
            backend.refuse = Some(refuses);
            let calls = backend.calls.clone();
            let mut rig = Rig::new(backend);
            let (id, observer) = rig.open();
            let at = rig.endpoints.local_address(id).unwrap();
            if answers {
                rig.work(late);
            }
            rig.work(refuses);
            for now in [3000, 3099] {
                assert_eq!(rig.poll(now), []);
                assert!(rig.endpoints.is_failing(id));
                assert!(rig.endpoints.reserved(at, None));
            }
            let overdue = EndpointEvent::HalfOverdue {
                endpoint: id,
                agent: late,
                bound: BOUND,
            };
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::Open(REFUSED),
            };
            assert_eq!(rig.poll(3100), [overdue, failed]);
            assert!(rig.endpoints.is_empty());
            assert!(!rig.endpoints.reserved(at, None));
            assert!(rig.endpoints.vacated(at, 3100), "a new add may try again");
            assert_eq!(
                calls.threads(Call::OpenSeat(late)).len(),
                usize::from(answers)
            );
            assert_eq!(rig.turn(3100), []);
            assert_eq!(calls.threads(Call::Close(late)).len(), 1);
            assert_eq!(observer.live_descriptors(), 0);
        }
    }
}

/// Asks for `id` back as the driver does: a retirement again in every cycle, a
/// reset once.
fn want(rig: &mut Rig, call: Call, id: EndpointId, first: bool) {
    if call == Call::Retire {
        rig.ask(call, id).unwrap_err();
    } else if first {
        assert!(rig.links.sender.post_event(AgentEvent::ResetRequested {
            endpoint: id,
            standing: Some(BackendEpoch::FIRST),
        }));
    }
}

/// A reset or a retirement that cannot start has the bound too, while the ring
/// of an agent is full or its `Attach` has no answer. Both halves are then
/// called back.
#[test]
fn an_endpoint_that_cannot_be_called_back_fails_at_the_bound() {
    for call in [Call::Reset, Call::Retire] {
        for (late, other) in AGENTS {
            for answers in [true, false] {
                let what = format!("{call:?} {late:?} {answers}");
                let mut backend = Local::new();
                backend.detach_bound = Some(BOUND);
                let mut rig = Rig::with(backend, small());
                let (id, observer) = rig.open();
                rig.work(other);
                if answers {
                    rig.work(late);
                    assert_eq!(rig.poll(0), [EndpointEvent::Opened(id)], "{what}");
                    fill(&rig, late);
                }
                want(&mut rig, call, id, true);
                for now in [1000, 1099] {
                    assert_eq!(rig.poll(now), [], "{what} {now}");
                    want(&mut rig, call, id, false);
                }
                let failed = EndpointEvent::Failed {
                    endpoint: id,
                    error: EndpointError::DetachBound {
                        agent: late,
                        bound: BOUND,
                    },
                };
                assert_eq!(rig.poll(1100), [failed], "{what}");
                assert!(rig.endpoints.is_empty(), "{what}");
                rig.work(other);
                assert_ne!(observer.live_descriptors(), 0, "{what}: late");
                assert_eq!(rig.turn(1100), [], "{what}");
                assert_eq!(rig.turn(1100), [], "{what}");
                assert_eq!(observer.live_descriptors(), 0, "{what}");
            }
        }
    }
}

/// A command that the agent took shows that it works, also when others filled its
/// ring again before the table looked: the driver posts some before it polls.
/// One that hangs then has the bound from that look on.
#[test]
fn a_ring_that_is_filled_again_starts_the_bound_again() {
    for call in [Call::Reset, Call::Retire] {
        for (busy, _) in AGENTS {
            for (bound, held_up) in [(BOUND, 100), (Duration::ZERO, 0)] {
                let what = format!("{call:?} {busy:?} {bound:?}");
                let mut backend = Local::new();
                backend.detach_bound = Some(bound);
                let mut rig = Rig::with(backend, small());
                let (id, _observer) = rig.open();
                assert_eq!(rig.next(), EndpointEvent::Opened(id));
                fill(&rig, busy);
                want(&mut rig, call, id, true);
                assert_eq!(rig.poll(0), [], "{what}");
                for round in 1..=2 {
                    rig.work(busy);
                    fill(&rig, busy);
                    want(&mut rig, call, id, false);
                    assert_eq!(rig.poll(round * held_up), [], "{what} {round}");
                }
                want(&mut rig, call, id, false);
                let failed = EndpointEvent::Failed {
                    endpoint: id,
                    error: EndpointError::DetachBound { agent: busy, bound },
                };
                assert_eq!(rig.poll(3 * held_up), [failed], "{what}");
            }
        }
    }
}

/// The same for the other half of an endpoint that is failing.
#[test]
fn a_ring_that_is_filled_again_starts_the_bound_of_a_failing_endpoint_again() {
    for (refuses, late) in AGENTS {
        for (bound, held_up) in [(BOUND, 100), (Duration::ZERO, 0)] {
            let mut backend = Local::new();
            backend.detach_bound = Some(bound);
            backend.refuse = Some(refuses);
            let mut rig = Rig::with(backend, small());
            let (id, _observer) = rig.open();
            rig.work(refuses);
            rig.work(late);
            fill(&rig, late);
            assert_eq!(rig.poll(0), []);
            for round in 1..=2 {
                rig.work(late);
                fill(&rig, late);
                assert_eq!(rig.poll(round * held_up), [], "{late:?} {bound:?}");
            }
            let overdue = EndpointEvent::HalfOverdue {
                endpoint: id,
                agent: late,
                bound,
            };
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::Open(REFUSED),
            };
            assert_eq!(rig.poll(3 * held_up), [overdue, failed], "{late:?}");
        }
    }
}

/// An agent asks for a reset once and is not heard again: it can be the one that
/// hangs. The bound holds until no agent is in the way, also when the ring was
/// filled again.
#[test]
fn a_reset_that_is_asked_for_once_has_the_bound() {
    for (late, other) in AGENTS {
        for attached in [true, false] {
            let what = format!("{late:?} {attached}");
            let mut backend = Local::new();
            backend.detach_bound = Some(BOUND);
            let mut rig = Rig::with(backend, small());
            let (id, _observer) = rig.open();
            rig.work(other);
            let mut start = 1000;
            if attached {
                rig.work(late);
                assert_eq!(rig.poll(0), [EndpointEvent::Opened(id)], "{what}");
                fill(&rig, late);
                ask_for_reset(&rig, id);
                assert_eq!(rig.poll(1000), [], "{what}");
                // Room ends the wish, and the next full ring is no matter.
                rig.work(late);
                assert_eq!(rig.poll(1050), [], "{what}");
                fill(&rig, late);
                for now in [2000, 3000] {
                    assert_eq!(rig.poll(now), [], "{what}");
                }
                ask_for_reset(&rig, id);
                assert_eq!(rig.poll(4000), [], "{what}");
                rig.work(late);
                fill(&rig, late);
                start = 5000;
            } else {
                ask_for_reset(&rig, id);
            }
            for now in [start, start + 99] {
                assert_eq!(rig.poll(now), [], "{what} {now}");
            }
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::DetachBound {
                    agent: late,
                    bound: BOUND,
                },
            };
            assert_eq!(rig.poll(start + 100), [failed], "{what}");
        }
    }
}

/// The wait for room before a reset is no part of the wait for the seats after
/// it, for a retirement that came meanwhile.
#[test]
fn a_call_that_went_out_ends_its_wait() {
    for full in [false, true] {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let mut rig = Rig::with(backend, small());
        let (id, _observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        fill(&rig, AgentKind::Sender);
        want(&mut rig, Call::Reset, id, true);
        assert_eq!(rig.poll(1000), []);
        rig.work(AgentKind::Sender);
        want(&mut rig, Call::Reset, id, true);
        assert_eq!(rig.poll(1010), [], "the call goes out");
        rig.work(AgentKind::Sender);
        rig.work(AgentKind::Receiver);
        if full {
            fill(&rig, AgentKind::Sender);
        }
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(1020), [], "both halves are back");
        if !full {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(1030), [], "the new seats go out");
        }
        let first = if full { 1020 } else { 2000 };
        for now in [first, first + 99] {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(now), [], "{full} {now}");
        }
        rig.ask(Call::Retire, id).unwrap_err();
        let events = rig.poll(first + 100);
        assert!(
            matches!(events[..], [EndpointEvent::Failed { .. }]),
            "{events:?}"
        );
    }
}

/// The wait for the `Attach` is no part of the wait for room after it.
#[test]
fn an_opened_endpoint_starts_a_new_wait() {
    for (late, other) in AGENTS {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let mut rig = Rig::with(backend, small());
        let (id, _observer) = rig.open();
        rig.work(other);
        for now in [0, 99] {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(now), []);
        }
        rig.work(late);
        fill(&rig, late);
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(100), [EndpointEvent::Opened(id)]);
        for now in [1000, 1099] {
            rig.ask(Call::Retire, id).unwrap_err();
            assert_eq!(rig.poll(now), [], "{late:?} {now}");
        }
        rig.ask(Call::Retire, id).unwrap_err();
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::DetachBound {
                agent: late,
                bound: BOUND,
            },
        };
        assert_eq!(rig.poll(1100), [failed]);
    }
}

/// An agent that takes other commands but does not answer the `Attach` gives no
/// sign: its seat may never open.
#[test]
fn other_commands_are_no_answer_to_the_attach() {
    for call in [Call::Reset, Call::Retire] {
        for (late, other) in AGENTS {
            let mut backend = Local::new();
            backend.detach_bound = Some(BOUND);
            let config = AgentConfig {
                command_budget: 1,
                ..AgentConfig::default()
            };
            let mut rig = Rig::with(backend, config);
            // More of them before the `Attach` than the agent takes here.
            fill(&rig, late);
            fill(&rig, late);
            let (id, _observer) = rig.open();
            rig.work(other);
            want(&mut rig, call, id, true);
            for now in [0, 50, 99] {
                assert_eq!(rig.poll(now), [], "{call:?} {late:?} {now}");
                rig.work(late);
                want(&mut rig, call, id, false);
            }
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::DetachBound {
                    agent: late,
                    bound: BOUND,
                },
            };
            assert_eq!(rig.poll(100), [failed], "{call:?} {late:?}");
        }
    }
}

/// The call for a half of an endpoint that is gone takes the first room that its
/// agent makes, before the reset of another endpoint.
#[test]
fn a_call_for_an_endpoint_that_is_gone_comes_first() {
    for (late, _) in AGENTS {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let config = AgentConfig {
            command_budget: 1,
            ..small()
        };
        let mut rig = Rig::with(backend, config);
        let [gone, stays] = [(); 2].map(|()| {
            let (id, _observer) = rig.open();
            assert_eq!(rig.next(), EndpointEvent::Opened(id));
            id
        });
        fill(&rig, late);
        for now in [0, 99] {
            rig.ask(Call::Retire, gone).unwrap_err();
            assert_eq!(rig.poll(now), []);
        }
        rig.ask(Call::Retire, gone).unwrap_err();
        let events = rig.poll(100);
        assert!(
            matches!(events[..], [EndpointEvent::Failed { endpoint, .. }] if endpoint == gone),
            "{events:?}"
        );
        // Room for one command.
        rig.work(late);
        want(&mut rig, Call::Reset, stays, true);
        assert_eq!(rig.poll(100), []);
        assert!(rig.endpoints.is_active(stays), "{late:?}: its reset waits");
        // The call is out: with room again, the reset follows.
        rig.work(late);
        want(&mut rig, Call::Reset, stays, true);
        assert_eq!(rig.poll(100), []);
        assert!(!rig.endpoints.is_active(stays), "{late:?}: its reset runs");
    }
}

/// Asks for a reset of `endpoint` as a publication does that needs one.
fn ask_for_reset(rig: &Rig, endpoint: EndpointId) {
    assert!(rig.links.sender.post_event(AgentEvent::ResetRequested {
        endpoint,
        standing: None,
    }));
}

/// A reset that is asked for within the interval of the last one waits for the
/// clock, so it does not count for the bound, also not once the interval is over.
/// Asked for again after that, it does.
#[test]
fn a_request_within_the_interval_has_no_bound() {
    use crate::agents::endpoints::RESET_BACKOFF_MIN;
    for (late, other) in AGENTS {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let mut rig = Rig::with(backend, small());
        let (id, _observer) = rig.open();
        assert_eq!(rig.turn(0), [EndpointEvent::Opened(id)]);
        ask_for_reset(&rig, id);
        assert_eq!(rig.poll(0), [], "the call goes out");
        assert_eq!(rig.turn(0), [], "both halves are back");
        assert_eq!(rig.poll(0), [], "the new seats go out");
        rig.work(other);
        for now in [1, 1000] {
            ask_for_reset(&rig, id);
            assert_eq!(rig.poll(now), [], "{late:?} {now}");
        }
        let after = RESET_BACKOFF_MIN;
        for now in [after, after + 1000] {
            assert_eq!(rig.poll(now), [], "{late:?} {now}");
        }
        ask_for_reset(&rig, id);
        for now in [after + 2000, after + 2099] {
            assert_eq!(rig.poll(now), [], "{late:?} {now}");
        }
        let failed = EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::DetachBound {
                agent: late,
                bound: BOUND,
            },
        };
        assert_eq!(rig.poll(after + 2100), [failed], "{late:?}");
    }
}

/// A reset that was asked for once is dropped when no agent is in its way any
/// more: its reason may be gone. An agent that hangs then is as any that hangs
/// with an endpoint that nobody wants back.
#[test]
fn a_request_that_was_refused_is_not_carried_out_later() {
    for attached in [true, false] {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let mut rig = Rig::with(backend, small());
        let (id, _observer) = rig.open();
        rig.work(AgentKind::Sender);
        if attached {
            rig.work(AgentKind::Receiver);
            assert_eq!(rig.poll(0), [EndpointEvent::Opened(id)]);
            fill(&rig, AgentKind::Receiver);
        }
        ask_for_reset(&rig, id);
        assert_eq!(rig.poll(0), []);
        rig.work(AgentKind::Receiver);
        let opened = [EndpointEvent::Opened(id)];
        assert_eq!(rig.poll(50), if attached { &[][..] } else { &opened[..] });
        for now in [1000, 2000, 3000] {
            assert_eq!(rig.poll(now), [], "{attached} {now}");
            assert!(rig.endpoints.is_active(id), "{attached} {now}");
        }
    }
}

/// A standing request that found an agent in the way is kept and tried again after
/// the interval. An agent that hangs by then fails the endpoint one bound after
/// that call.
#[test]
fn a_standing_request_that_was_refused_is_carried_out_later() {
    use crate::agents::endpoints::RESET_BACKOFF_MIN;
    for (busy, _) in AGENTS {
        for (hangs, works) in AGENTS {
            let what = format!("{busy:?} {hangs:?}");
            let mut backend = Local::new();
            backend.detach_bound = Some(BOUND);
            let mut rig = Rig::with(backend, small());
            let (id, _observer) = rig.open();
            assert_eq!(rig.turn(0), [EndpointEvent::Opened(id)]);
            fill(&rig, busy);
            want(&mut rig, Call::Reset, id, true);
            assert_eq!(rig.poll(1000), [], "{what}");
            rig.work(busy);
            let again = 1000 + RESET_BACKOFF_MIN;
            for now in [2000, again - 1] {
                assert_eq!(rig.poll(now), [], "{what}");
                assert!(rig.endpoints.is_active(id), "{what} {now}");
            }
            assert_eq!(rig.poll(again), [], "{what}");
            assert!(!rig.endpoints.is_active(id), "{what}: the call is out");
            rig.work(works);
            assert_eq!(rig.poll(again + 99), [], "{what}");
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::DetachBound {
                    agent: hangs,
                    bound: BOUND,
                },
            };
            assert_eq!(rig.poll(again + 100), [failed], "{what}");
        }
    }
}

/// An agent that has room is not in the way, however long the other one is: its
/// count ends when it makes room, and starts anew when its ring is full again.
#[test]
fn an_agent_that_is_ready_has_no_count() {
    for call in [Call::Reset, Call::Retire] {
        for (ready, busy) in AGENTS {
            let what = format!("{call:?} {ready:?}");
            let mut backend = Local::new();
            backend.detach_bound = Some(BOUND);
            let mut rig = Rig::with(backend, small());
            let (id, _observer) = rig.open();
            assert_eq!(rig.next(), EndpointEvent::Opened(id));
            fill(&rig, ready);
            fill(&rig, busy);
            want(&mut rig, call, id, true);
            assert_eq!(rig.poll(0), [], "{what}");
            rig.work(ready);
            let keep_busy = |rig: &mut Rig| {
                rig.work(busy);
                fill(rig, busy);
                want(rig, call, id, false);
            };
            for now in [50, 100, 150, 200, 250, 300] {
                keep_busy(&mut rig);
                assert_eq!(rig.poll(now), [], "{what} {now}");
            }
            fill(&rig, ready);
            for now in [350, 400, 449] {
                keep_busy(&mut rig);
                assert_eq!(rig.poll(now), [], "{what} {now}");
            }
            keep_busy(&mut rig);
            let failed = EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::DetachBound {
                    agent: ready,
                    bound: BOUND,
                },
            };
            assert_eq!(rig.poll(450), [failed], "{what}");
        }
    }
}

/// An endpoint that nobody wants back has no bound, however long an agent takes
/// for its `Attach` or its ring is full. A wish that ends takes its count with
/// it.
#[test]
fn an_endpoint_that_stays_has_no_bound() {
    let mut backend = Local::new();
    backend.detach_bound = Some(BOUND);
    let mut rig = Rig::with(backend, small());
    let (id, _observer) = rig.open();
    for now in [0, 1000, 2000] {
        assert_eq!(rig.poll(now), []);
    }
    assert_eq!(rig.turn(2000), [EndpointEvent::Opened(id)]);
    fill(&rig, AgentKind::Sender);
    for now in [3000, 4000] {
        assert_eq!(rig.poll(now), []);
    }
    for now in [5000, 5099] {
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(now), []);
    }
    // Another publication holds it again.
    assert_eq!(rig.poll(6000), []);
    for now in [7000, 7099] {
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(now), []);
    }
}

/// A reset that waits for its interval waits for the clock and not for an
/// agent: its bound begins when the interval is over.
#[test]
fn the_interval_of_a_reset_is_not_part_of_the_bound() {
    use crate::agents::endpoints::RESET_BACKOFF_MIN;
    let mut backend = Local::new();
    backend.detach_bound = Some(BOUND);
    let mut rig = Rig::with(backend, small());
    let (id, _observer) = rig.open();
    assert_eq!(rig.turn(0), [EndpointEvent::Opened(id)]);
    want(&mut rig, Call::Reset, id, true);
    assert_eq!(rig.poll(0), []);
    // Reset at 0, and attached again but for the answers.
    assert_eq!(rig.turn(0), []);
    assert!(rig.links.sender.post_event(AgentEvent::ResetRequested {
        endpoint: id,
        standing: Some(BackendEpoch::FIRST.next().unwrap()),
    }));
    for now in [1, 1000, RESET_BACKOFF_MIN, RESET_BACKOFF_MIN + 99] {
        assert_eq!(rig.poll(now), [], "{now}");
    }
    let events = rig.poll(RESET_BACKOFF_MIN + 100);
    assert!(
        matches!(events[..], [EndpointEvent::Failed { .. }]),
        "{events:?}"
    );
}

/// The seats of a reopened endpoint wait for room in the rings. A retirement
/// meanwhile has the bound, and the seats go with the endpoint.
#[test]
fn a_reopened_endpoint_without_room_fails_at_the_bound() {
    let mut backend = Local::new();
    backend.detach_bound = Some(BOUND);
    let mut rig = Rig::with(backend, small());
    let (id, observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    rig.ask(Call::Reset, id).unwrap();
    rig.work(AgentKind::Sender);
    rig.work(AgentKind::Receiver);
    fill(&rig, AgentKind::Sender);
    for now in [0, 1000, 2000] {
        assert_eq!(rig.poll(now), [], "nobody wants it back");
    }
    for now in [3000, 3099] {
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(now), []);
    }
    rig.ask(Call::Retire, id).unwrap_err();
    let failed = EndpointEvent::Failed {
        endpoint: id,
        error: EndpointError::DetachBound {
            agent: AgentKind::Sender,
            bound: BOUND,
        },
    };
    assert_eq!(rig.poll(3100), [failed]);
    assert_eq!(observer.live_descriptors(), 0);
    rig.open_after(AgentKind::Sender);
}

/// Once there is room for its seats, their agents have the whole bound to open
/// them.
#[test]
fn a_reopened_endpoint_with_room_starts_a_new_wait() {
    let mut backend = Local::new();
    backend.detach_bound = Some(BOUND);
    let mut rig = Rig::with(backend, small());
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    rig.ask(Call::Reset, id).unwrap();
    rig.work(AgentKind::Sender);
    rig.work(AgentKind::Receiver);
    fill(&rig, AgentKind::Sender);
    for now in [0, 0] {
        assert_eq!(rig.poll(now), [], "the ring has no room for the seat");
    }
    for now in [1000, 1099] {
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(now), [], "{now}");
    }
    rig.work(AgentKind::Sender);
    for now in [2000, 3000, 3099] {
        rig.ask(Call::Retire, id).unwrap_err();
        assert_eq!(rig.poll(now), [], "{now}");
    }
    rig.ask(Call::Retire, id).unwrap_err();
    let events = rig.poll(3100);
    assert!(
        matches!(events[..], [EndpointEvent::Failed { .. }]),
        "{events:?}"
    );
}

/// A stop goes round the endpoints that are not done, all at once (ADR-0145
/// rule 10): two that take 100 ns each end after 100 ns of the clock, which the
/// backend learns only from `poll`. One past the bound of its backend is not
/// counted as retired. The agents are gone before the first round.
#[test]
fn a_stop_waits_for_the_longest_bound_of_its_endpoints() {
    for expires in [false, true] {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let mut rig = Rig::new(backend);
        let opened = [(); 2].map(|()| {
            let (id, observer) = rig.open();
            assert_eq!(rig.next(), EndpointEvent::Opened(id));
            observer
        });
        *device.lock().unwrap() = Device {
            takes: Some(100),
            expires,
            ..Device::default()
        };
        let agents_alive = Arc::default();
        rig.agents.as_mut().unwrap().0.record_calls(&agents_alive);
        let mut now = 0;
        let (retired, events) = rig.stop_events(|| {
            assert_eq!(Arc::strong_count(&agents_alive), 1);
            now += 10;
            now
        });
        assert_eq!(retired, if expires { 0 } else { 2 });
        let failed = events.iter().filter(|event| {
            let error = EndpointError::Drain(OpenError::BoundExpired);
            matches!(event, EndpointEvent::Failed { error: found, .. } if *found == error)
        });
        assert_eq!((failed.count(), events.len()), (2 - retired, 2 - retired));
        let counted = rig.endpoints.counters().failed;
        assert_eq!(counted, if expires { 2 } else { 0 });
        let device = device.lock().unwrap();
        assert_eq!((device.polls, device.now), (11, 110), "{expires}");
        assert_eq!(device.asked, 20, "each endpoint once per round");
        for observer in opened {
            assert_eq!(observer.live_descriptors(), 0, "{expires}");
        }
    }
}

/// What an endpoint past its bound gives back only at the stop closes before
/// the first round, however long another one takes.
#[test]
fn a_late_half_closes_before_the_rounds_of_a_stop() {
    for late in [AgentKind::Sender, AgentKind::Receiver] {
        let mut backend = Local::new();
        backend.detach_bound = Some(Duration::ZERO);
        let device = Arc::clone(&backend.device);
        let mut rig = Rig::new(backend);
        let [(lost, observer), (_, other)] = [(); 2].map(|()| {
            let (id, observer) = rig.open();
            assert_eq!(rig.next(), EndpointEvent::Opened(id));
            (id, observer)
        });
        rig.ask(Call::Retire, lost).unwrap();
        // The other agent answers in time.
        let (agents, halves) = rig.agents.as_mut().unwrap();
        match late {
            AgentKind::Sender => agents.receiver.do_work(&mut halves.receiver, 0),
            AgentKind::Receiver => agents.sender.do_work(&mut halves.sender, 0),
        }
        .unwrap();
        assert_eq!(rig.poll(0), []);
        assert_eq!(rig.poll(0).len(), 1);
        assert_ne!(observer.live_descriptors(), 0, "{late:?} still has it");
        device.lock().unwrap().takes = Some(100);
        let mut now = 0;
        let retired = rig.stop_by(|| {
            assert_eq!(observer.live_descriptors(), 0, "{late:?} {now}");
            assert_ne!(other.live_descriptors(), 0, "{late:?} {now}");
            now += 50;
            now
        });
        assert_eq!((retired, now), (1, 150), "{late:?}");
        assert_eq!(other.live_descriptors(), 0, "{late:?}");
    }
}

/// An endpoint that cannot be joined at the stop fails, and is counted.
#[test]
fn a_join_that_fails_at_the_stop_is_counted() {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let mut rig = Rig::new(backend);
    let (id, observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    device.lock().unwrap().busy = Some((Call::Join, Err(OpenError::HalvesNotJoined)));
    let failed = EndpointEvent::Failed {
        endpoint: id,
        error: EndpointError::Join(OpenError::HalvesNotJoined),
    };
    assert_eq!(rig.stop_events(|| 0), (0, vec![failed]));
    assert_eq!(rig.endpoints.counters().failed, 1);
    assert_eq!(observer.live_descriptors(), 0);
}

/// A panic in the drop of an agent does not keep the endpoints from retiring.
#[test]
fn a_panic_in_the_drop_of_an_agent_leaves_the_stop_whole() {
    let mut rig = Rig::new(Local::new());
    let (id, observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    let dropped = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&dropped);
    let (agents, _) = rig.agents.as_mut().unwrap();
    agents.receiver.core.on_drop = Some(OnDrop(Box::new(move || {
        seen.store(true, Ordering::Release);
        panic!("the drop of an agent");
    })));
    assert_eq!(rig.stop(), 1);
    assert!(dropped.load(Ordering::Acquire));
    assert_eq!(observer.live_descriptors(), 0);
}

/// A stop during a reset finishes the reset and drops the endpoint, without a
/// reopen or a retirement. One during a retirement goes on with it, without
/// another join.
#[test]
fn a_stop_goes_on_with_a_reset_or_a_retirement() {
    for call in [Call::Reset, Call::Retire] {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let calls = backend.calls.clone();
        let mut rig = Rig::new(backend);
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        device.lock().unwrap().takes = Some(100);
        rig.ask(call, id).unwrap();
        assert_eq!(rig.turn(0), []);
        assert_eq!(Device::asked(&device), 1, "{call:?}");
        let mut now = 0;
        let retired = rig.stop_by(|| {
            now += 50;
            now
        });
        assert_eq!(retired, usize::from(call == Call::Retire));
        assert_eq!(Device::joins(&device), 1, "{call:?}");
        assert_eq!(Device::asked(&device), 2, "{call:?}");
        assert!(calls.threads(Call::Reopen).is_empty(), "{call:?}");
        let retires = calls.threads(Call::Retire).len();
        assert_eq!(retires, usize::from(call == Call::Retire));
        assert_eq!(observer.live_descriptors(), 0, "{call:?}");
    }
}

/// A stop before the agents read `Attach`: the seats are dropped, never
/// opened, and the endpoint with them (ADR-0145 rule 10).
#[test]
fn a_seat_unread_at_the_stop_is_never_opened() {
    let backend = Local::new();
    let calls = backend.calls.clone();
    let mut rig = Rig::new(backend);
    let (_, observer) = rig.open();
    assert_eq!(rig.stop(), 0);
    assert!(rig.endpoints.is_empty());
    assert_eq!(observer.live_descriptors(), 0);
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        assert!(calls.threads(Call::OpenSeat(agent)).is_empty());
    }
    assert!(calls.threads(Call::Retire).is_empty());
}

/// ADR-0146 over any backend: an address in use at the reopen is waited for,
/// and one that comes back different fails the endpoint, whose new seats never
/// open.
#[test]
fn a_reopen_waits_for_its_address_and_takes_no_other() {
    let in_use = OpenError::Os {
        operation: "bind",
        errno: Errno::ADDRINUSE.raw(),
    };
    let mut rig = Rig::new(Local::new());
    let (id, observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    observer.push_open(Err(in_use));
    rig.endpoints.reset(&rig.links, id).unwrap();
    let (agents, halves) = rig.agents.as_mut().unwrap();
    let mut events = Vec::new();
    for now in [0, 0, 1_000_000, 1_000_000, 1_000_000] {
        agents.do_work(halves, now).unwrap();
        rig.endpoints
            .poll(&rig.links, now, |event| events.push(event), |_| {});
    }
    let reopened = EndpointEvent::Reopened {
        endpoint: id,
        returned: 0,
    };
    assert_eq!(events, [reopened]);
    assert_eq!(rig.endpoints.counters().reopens_waited, 1);

    let expected = rig.endpoints.local_address(id).unwrap();
    let mut moved = default_probes(&SocketsConfig::new(expected));
    moved.local.set_port(49_999);
    observer.push_open(Ok(moved));
    rig.endpoints.reset(&rig.links, id).unwrap();
    let failed = EndpointEvent::Failed {
        endpoint: id,
        error: EndpointError::AddressChanged {
            expected,
            found: moved.local,
        },
    };
    assert_eq!(rig.next(), failed);
    assert_eq!(observer.live_descriptors(), 0);
}

/// ADR-0146 rule 12: the first error that a shard reports for the RX half
/// stays its failure, and the endpoint resets once for both.
#[test]
fn a_second_shard_error_keeps_the_first_failure() {
    let mut rig = Rig::new(Local::new());
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    let (_, halves) = rig.agents.as_mut().unwrap();
    let Some((_, Half::Rx(rx))) = halves.receiver.halves.first_mut() else {
        panic!("the receiver holds the RX half");
    };
    rx.shared_recv_failed(Errno::CONNABORTED);
    let first = rx.failure();
    assert!(first.is_some());
    rx.shared_recv_failed(Errno::NOSYS);
    assert_eq!(rx.failure(), first);
    let reopened = EndpointEvent::Reopened {
        endpoint: id,
        returned: 0,
    };
    assert_eq!(rig.next(), reopened);
    assert_eq!(rig.endpoints.counters().resets, 1);
}

/// A stop with one seat opened and the other unread: nothing is joined or
/// retired, and both sides close.
#[test]
fn a_stop_with_one_half_open_joins_nothing() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let backend = Local::new();
        let calls = backend.calls.clone();
        let mut rig = Rig::new(backend);
        let (_, observer) = rig.open();
        let (agents, halves) = rig.agents.as_mut().unwrap();
        match agent {
            AgentKind::Sender => agents.sender.do_work(&mut halves.sender, 0).unwrap(),
            AgentKind::Receiver => agents.receiver.do_work(&mut halves.receiver, 0).unwrap(),
        };
        assert_eq!(rig.stop(), 0, "{agent:?}");
        assert_eq!(observer.live_descriptors(), 0, "{agent:?}");
        assert_eq!(calls.threads(Call::Close(agent)).len(), 1, "{agent:?}");
        assert!(calls.threads(Call::Join).is_empty());
        assert!(calls.threads(Call::Retire).is_empty());
    }
}

/// The conductor's side goes without a stop while the agents run on threads,
/// after both seats opened or before (ADR-0145 rule 7): each half closes on the
/// thread of its agent, and no descriptor stays open.
#[test]
fn halves_close_on_their_threads_when_the_conductor_is_gone() {
    for mode in [ThreadingMode::Dedicated, ThreadingMode::SharedNetwork] {
        for wait in [true, false] {
            let backend = Local::new();
            let calls = backend.calls.clone();
            let mut rig = Rig::new(backend);
            let (agents, _) = rig.agents.take().unwrap();
            let runner = AgentRunner::start(
                mode,
                agents,
                AgentConfig::default(),
                YieldThenSleep::default,
            )
            .unwrap();
            let (id, observer) = rig.open();
            if wait {
                assert_eq!(rig.next(), EndpointEvent::Opened(id));
            }
            let threads = [AgentKind::Sender, AgentKind::Receiver]
                .map(|agent| (agent, thread_of(Some(&runner), agent)));
            drop(rig);
            drop(runner);
            let deadline = Instant::now() + Duration::from_secs(20);
            while observer.live_descriptors() != 0 {
                assert!(Instant::now() < deadline, "{mode:?} {wait}");
                std::thread::yield_now();
            }
            for (agent, thread) in threads {
                for made in calls.threads(Call::Close(agent)) {
                    assert_eq!(made, thread, "{mode:?} {wait}");
                }
                let opened = calls.threads(Call::OpenSeat(agent));
                assert_eq!(opened, calls.threads(Call::Close(agent)));
                assert!(!wait || opened.len() == 1, "{mode:?}");
            }
        }
    }
}

/// An open whose split is refused leaves the address free and still noted as
/// just given up, and uses up an instance number. The next open there works.
#[test]
fn an_open_after_a_refused_split_takes_the_address() {
    let config = AgentConfig::default();
    let (mut agents, links) = network_agents::<Scripted>(config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&config, scripted());
    let at = SocketAddr::from(([127, 0, 0, 1], 41));
    let mut events = Vec::new();
    let mut turn = |endpoints: &mut Endpoints<Scripted>, now| {
        for _ in 0..4 {
            agents.do_work(&mut halves, now).unwrap();
            endpoints.poll(&links, now, |event| events.push(event), |_| {});
        }
    };
    let id = endpoints
        .open_over(&links, EndpointRequest::new(at), S::new())
        .unwrap();
    turn(&mut endpoints, 5);
    endpoints.retire(&links, id).unwrap();
    turn(&mut endpoints, 5);
    assert!(endpoints.vacated(at, 5));
    let socket = S::new();
    let observer = socket.observer();
    socket.fail_next_clone(Errno::NOSYS);
    let refused = endpoints.open_over(&links, EndpointRequest::new(at), socket);
    assert!(
        matches!(
            refused,
            Err(EndpointError::Open(OpenError::Os {
                operation: "dup",
                ..
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(observer.live_descriptors(), 0);
    assert!(endpoints.vacated(at, 5));
    let again = endpoints
        .open_over(&links, EndpointRequest::new(at), S::new())
        .unwrap();
    assert!(!endpoints.vacated(at, 5));
    assert_eq!(again.0, id.0 + 2, "a refused open uses up a number");
    turn(&mut endpoints, 5);
    assert!(endpoints.is_active(again));
}

/// The first check of the validation of ADR-0145: the driver over sockets is
/// `Send`, and so are the agents and links over halves that are not.
#[test]
fn the_driver_and_the_agents_are_send() {
    fn send<T: Send>() {}
    send::<crate::embedded::EmbeddedDriver>();
    send::<NetworkAgents<Local>>();
    send::<AgentLinks<Local>>();
    send::<Endpoints<Scripted>>();
}

/// An address stays reserved while its endpoint fails, until the half that
/// opened is back.
#[test]
fn a_failing_endpoint_reserves_its_address() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let mut backend = Local::new();
        backend.refuse = Some(agent);
        let mut rig = Rig::new(backend);
        let at = SocketAddr::from(([127, 0, 0, 1], 41));
        let id = rig
            .endpoints
            .open(&rig.links, EndpointRequest::new(at))
            .unwrap();
        assert!(!rig.endpoints.reserved(at, None) && !rig.endpoints.is_failing(id));
        let (agents, halves) = rig.agents.as_mut().unwrap();
        agents.do_work(halves, 0).unwrap();
        rig.endpoints
            .poll(&rig.links, 0, |event| panic!("{event:?}"), |_| {});
        assert!(rig.endpoints.reserved(at, None) && rig.endpoints.is_failing(id));
        assert!(matches!(
            rig.next(),
            EndpointEvent::Failed { endpoint, .. } if endpoint == id
        ));
        assert!(!rig.endpoints.reserved(at, None) && !rig.endpoints.is_failing(id));
    }
}

/// One Back already in the table at the stop, the other still unread.
#[test]
fn a_back_in_the_table_counts_at_the_stop() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let mut rig = Rig::new(Local::new());
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id));
        rig.endpoints.retire(&rig.links, id).unwrap();
        let (agents, halves) = rig.agents.as_mut().unwrap();
        match agent {
            AgentKind::Sender => agents.sender.do_work(&mut halves.sender, 0).unwrap(),
            AgentKind::Receiver => agents.receiver.do_work(&mut halves.receiver, 0).unwrap(),
        };
        rig.endpoints
            .poll(&rig.links, 0, |event| panic!("{event:?}"), |_| {});
        assert_eq!(rig.stop(), 1, "{agent:?}");
        assert_eq!(observer.live_descriptors(), 0, "{agent:?}");
    }
}

/// A seat that the agent cannot hold is dropped, not opened.
#[test]
fn a_seat_of_the_other_agent_is_not_opened() {
    let mut backend = Local::new();
    let calls = backend.calls.clone();
    let (_endpoint, seats) = backend.open(&request(), InstanceId::FIRST).unwrap();
    let (mut agents, links) = network_agents::<Local>(AgentConfig::default()).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let endpoint = EndpointId(1);
    links
        .sender
        .post(|reply| AgentCommand::Attach {
            reply,
            endpoint,
            seat: HalfSeat::Rx(seats.rx),
            control_group: false,
        })
        .unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    assert!(matches!(
        links.sender.take_event(),
        Some(AgentEvent::Refused { error: None, .. })
    ));
    assert!(
        calls
            .threads(Call::OpenSeat(AgentKind::Receiver))
            .is_empty()
    );
}

/// A table dropped with an endpoint in it drops the endpoint before the
/// backend.
#[test]
fn a_dropped_table_drops_its_endpoints_before_the_backend() {
    let backend = Local::new();
    let calls = backend.calls.clone();
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    drop(rig);
    let calls = calls.0.lock().unwrap();
    let drops: Vec<Call> = calls
        .iter()
        .map(|(call, _)| *call)
        .filter(|call| matches!(call, Call::DropEndpoint | Call::DropBackend))
        .collect();
    assert_eq!(drops, [Call::DropEndpoint, Call::DropBackend]);
}

/// A runner dropped without a stop asks its agents to stop, also while the
/// conductor keeps its links: each thread closes its own half.
#[test]
fn a_dropped_runner_stops_its_agents() {
    for mode in [ThreadingMode::SharedNetwork, ThreadingMode::Dedicated] {
        let backend = Local::new();
        let calls = backend.calls.clone();
        let mut rig = Rig::new(backend);
        let (agents, _) = rig.agents.take().unwrap();
        let config = AgentConfig::default();
        let runner = AgentRunner::start(mode, agents, config, YieldThenSleep::default).unwrap();
        let (id, observer) = rig.open();
        assert_eq!(rig.next(), EndpointEvent::Opened(id), "{mode:?}");
        let threads = [AgentKind::Sender, AgentKind::Receiver]
            .map(|agent| (agent, thread_of(Some(&runner), agent)));
        drop(runner);
        let deadline = Instant::now() + Duration::from_secs(30);
        while observer.live_descriptors() != 0 {
            assert!(Instant::now() < deadline, "{mode:?}: an agent runs on");
            std::thread::yield_now();
        }
        for (agent, thread) in threads {
            assert_eq!(calls.threads(Call::Close(agent)), [thread], "{mode:?}");
        }
    }
}
