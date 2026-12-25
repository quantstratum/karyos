// SPDX-License-Identifier: Apache-2.0

//! A backend in memory: two ends of a cable in one process, without a socket.
//!
//! Like a device with one port, an end that cannot get its memory back within
//! its bound, or fails to open an endpoint, has nothing left to serve. A
//! [`Handle`] causes the faults from outside, on any thread. The halves are not
//! `Send`.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64};
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::{
    Backend, BufferSize, CapabilitySnapshot, ClockInfo, CopyMode, EndpointRequest,
    ObservationPoints, Platform, Progress, QueueAssignment, RxBack, RxHalf, Seat, Seats, TxBack,
    TxHalf,
};
use karyos_io::backend::{
    BackendEpoch, BackendFailure, Budget, CancelOutcome, CapabilityState, ClaimError, ClockDomain,
    ClockEpoch, Commit, CommitError, CommitRejected, CompletionHandler, CompletionOutcome,
    Exposure, FlushOutcome, FlushRequest, FlushStop, GateDecision, InstanceId, OpenError, PathId,
    PendingCause, QueueError, Reason, Release, ReturnReason, RouteError, RouteId, RxBackend,
    RxDatagram, RxHandler, RxOutcome, RxStop, SenderGate, SenderToken, Spent, SubmissionId,
    TX_REPORT_CAPACITY, TxBackend, TxEntry, TxFrame, TxItemOutcome, TxQueueConfig, TxQueueId,
    TxReport, TxTicket,
};
use karyos_io::sockets::ops::Errno;

use crate::harness::Fault;

/// The longest datagram.
const MAX_DATAGRAM: u16 = 1472;
/// The first port that an end chooses when the request names none.
const FIRST_PORT: u16 = 40_000;
/// Datagrams that wait in one endpoint; more are lost, as on a network.
const INBOX: usize = 4096;
/// Linux and macOS number.
const EIO: i32 = 5;

/// A fault built into an end, for the tests of the suite: each one breaks the
/// contract in one place, and the case of that place has to fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Defect {
    /// The end after this cause is kept secret: `poll` goes on to say that
    /// there is something to serve.
    SilentEnd(End),
    /// An address in use opens again.
    SharedAddress,
    /// A claimed slot that is dropped never comes back.
    SlotLost,
    /// Items that a full report has no room for are lost.
    LostInReport,
    /// The items of one flush leave in the reverse order.
    LastFirst,
    /// A permit above the offer sends all that was offered.
    BrokenGate,
    /// A poll takes no notice of its budget of operations.
    PollsOn,
    /// A closed TX half does not say what it did not send.
    ForgetsUnsent,
    /// A flush without a link asks the gate.
    AsksWithoutLink,
    /// The TX half sends nothing more after a thousand datagrams.
    Tires,
    /// A reset that had to wait once never ends, also with its memory back.
    EndlessWait,
    /// The TX half fails when the link comes back.
    FailsWithLink,
    /// The clock of the device stands still once every half was closed, as in
    /// a stop, so a bound that counts on it never passes there. After an agent
    /// failed the clock goes on.
    ClockOfTheHalves,
}

/// Why an end has nothing left to serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// [`Fault::PortEnds`], with no endpoint open.
    Unused,
    /// [`Fault::PortEnds`], with an endpoint open.
    Used,
    /// [`Fault::PortEnds`], after an agent failed.
    AfterAgent,
    /// A failed open.
    Open,
    /// A reset past its bound.
    Reset,
    /// A reset past its bound, after an agent failed.
    ResetAfterAgent,
    /// A retirement past its bound.
    Retirement,
}

/// Locks, also after a panic elsewhere: every change under these locks is
/// complete before the next call can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one endpoint received and did not lend yet.
#[derive(Debug)]
struct Inbox {
    local: SocketAddr,
    waiting: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
}

/// The endpoints of both ends by address. One is in use as long as its
/// endpoint, a seat, a half or the device still has its inbox.
#[derive(Debug, Default)]
struct Wire(Mutex<BTreeMap<SocketAddr, Weak<Inbox>>>);

impl Wire {
    fn bind(&self, local: SocketAddr, shared: bool) -> Result<Arc<Inbox>, OpenError> {
        let mut bound = lock(&self.0);
        bound.retain(|_, inbox| inbox.strong_count() > 0);
        let ports = match local.port() {
            0 => FIRST_PORT..=u16::MAX,
            port => port..=port,
        };
        let free = ports
            .map(|port| SocketAddr::new(local.ip(), port))
            .find(|address| shared || !bound.contains_key(address))
            .ok_or_else(|| OpenError::Os {
                operation: "bind",
                errno: Errno::ADDRINUSE.raw(),
            })?;
        let inbox = Arc::new(Inbox {
            local: free,
            waiting: Mutex::default(),
        });
        let _ = bound.insert(free, Arc::downgrade(&inbox));
        Ok(inbox)
    }

    /// Nobody at the address, or no room there: the datagram is lost.
    fn carry(&self, source: SocketAddr, destination: SocketAddr, bytes: Vec<u8>) {
        let inbox = lock(&self.0).get(&destination).and_then(Weak::upgrade);
        if let Some(inbox) = inbox {
            let mut waiting = lock(&inbox.waiting);
            if waiting.len() < INBOX {
                waiting.push_back((source, bytes));
            }
        }
    }
}

/// What a test runs on the thread of an agent, which it makes fail.
type Trap = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Device {
    defect: Option<Defect>,
    /// The driver clock of the last [`Backend::poll`].
    now: u64,
    /// No memory comes back.
    held: bool,
    link_down: bool,
    open_fails: bool,
    failing: Option<AgentKind>,
    trap: Option<(AgentKind, Trap)>,
    trapped: bool,
    endpoints: usize,
    /// Halves that were opened and not closed; a dropped one still counts.
    halves: usize,
    /// When the oldest reset or retirement that waits began, and which.
    waits: Option<(u64, End)>,
    ended: Option<End>,
    /// What the device never gave back.
    kept: Vec<Arc<Inbox>>,
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Device")
            .field("now", &self.now)
            .field("held", &self.held)
            .field("endpoints", &self.endpoints)
            .field("waits", &self.waits)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

/// Causes the faults of one end, from any thread.
#[derive(Debug, Clone)]
pub struct Handle(Arc<Mutex<Device>>);

impl Handle {
    /// Causes `fault`. [`Fault::AgentFails`] is not one of them:
    /// [`trap`](Self::trap) does that.
    ///
    /// # Errors
    ///
    /// The fault that this cannot cause.
    pub fn cause(&self, fault: Fault) -> Result<(), String> {
        let mut device = lock(&self.0);
        match fault {
            Fault::PortEnds => {
                let end = if device.trapped {
                    End::AfterAgent
                } else if device.endpoints == 0 {
                    End::Unused
                } else {
                    End::Used
                };
                let _ = device.ended.get_or_insert(end);
            }
            Fault::OpenFails => device.open_fails = true,
            Fault::MemoryHeld => device.held = true,
            Fault::MemoryBack => {
                device.held = false;
                device.waits = None;
            }
            Fault::LinkDown => device.link_down = true,
            Fault::LinkUp => {
                device.link_down = false;
                if device.defect == Some(Defect::FailsWithLink) {
                    device.failing = Some(AgentKind::Sender);
                }
            }
            Fault::HalfFails(agent) => device.failing = Some(agent),
            other => return Err(format!("the handle cannot do this: {other}")),
        }
        Ok(())
    }

    /// Runs `trap` once on the thread of `agent`, at the next call of one of
    /// its halves. One that panics makes the agent fail.
    pub fn trap(&self, agent: AgentKind, trap: impl FnOnce() + Send + 'static) {
        lock(&self.0).trap = Some((agent, Box::new(trap)));
    }

    fn has(&self, defect: Defect) -> bool {
        lock(&self.0).defect == Some(defect)
    }

    fn link_down(&self) -> bool {
        lock(&self.0).link_down
    }

    fn spring(&self, agent: AgentKind) {
        let trap = {
            let mut device = lock(&self.0);
            match device.trap.take_if(|(of, _)| *of == agent) {
                Some((_, trap)) => {
                    device.trapped = true;
                    trap
                }
                None => return,
            }
        };
        trap();
    }
}

/// One end of a cable: a [`Backend`].
#[derive(Debug)]
pub struct Cable {
    wire: Arc<Wire>,
    device: Handle,
    /// How long a reset or a retirement may wait, in nanoseconds.
    bound: u64,
}

impl Cable {
    /// The two ends of a new cable, whose devices give their memory back
    /// within `bound` or never.
    #[must_use]
    pub fn pair(bound: Duration) -> (Self, Self) {
        let wire = Arc::new(Wire::default());
        let end = || Self {
            wire: Arc::clone(&wire),
            device: Handle(Arc::default()),
            bound: u64::try_from(bound.as_nanos()).unwrap_or(u64::MAX),
        };
        (end(), end())
    }

    /// An end with `defect`.
    #[must_use]
    pub fn with(self, defect: Defect) -> Self {
        lock(&self.device.0).defect = Some(defect);
        self
    }

    /// The handle of this end.
    #[must_use]
    pub fn handle(&self) -> Handle {
        self.device.clone()
    }

    /// The address of both ends; endpoints differ in their ports.
    #[must_use]
    pub const fn address() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn has(&self, defect: Defect) -> bool {
        self.device.has(defect)
    }

    fn seats(&self, endpoint: &Endpoint) -> Seats<Self> {
        let capabilities = snapshot(endpoint);
        let place = || Place {
            inbox: Arc::clone(&endpoint.inbox),
            device: self.device.clone(),
            snapshot: capabilities,
        };
        Seats {
            tx: TxSeat {
                place: place(),
                wire: Arc::clone(&self.wire),
                request: endpoint.request,
            },
            rx: RxSeat(place()),
            capabilities,
        }
    }

    /// One step of a reset or of a retirement, which `why` names.
    fn give_back(
        &self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
        why: End,
    ) -> Result<Progress, OpenError> {
        let unsent = endpoint.unsent.as_mut().ok_or(OpenError::HalvesNotJoined)?;
        let Some(mut writer) = report.writer() else {
            return Ok(Progress::More);
        };
        while let Some(entry) = unsent.pop_front() {
            if writer.push(entry).is_err() {
                unsent.push_front(entry);
                return Ok(Progress::More);
            }
        }
        let mut device = lock(&self.device.0);
        let waits =
            device.held || (endpoint.began.is_some() && device.defect == Some(Defect::EndlessWait));
        if !waits {
            return Ok(Progress::Done);
        }
        let now = device.now;
        let began = *endpoint.began.get_or_insert(now);
        if device.waits.is_none_or(|(oldest, _)| began < oldest) {
            device.waits = Some((began, why));
        }
        if device.ended.is_none() && now.saturating_sub(began) < self.bound {
            return Ok(Progress::NotYet);
        }
        device.kept.push(Arc::clone(&endpoint.inbox));
        Err(OpenError::BoundExpired)
    }
}

/// What the conductor keeps of an endpoint.
#[derive(Debug)]
pub struct Endpoint {
    inbox: Arc<Inbox>,
    request: EndpointRequest,
    instance: InstanceId,
    epoch: BackendEpoch,
    /// What the TX half left, once the halves are joined.
    unsent: Option<VecDeque<TxEntry>>,
    /// When the reset or the retirement began.
    began: Option<u64>,
    device: Handle,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let mut device = lock(&self.device.0);
        device.endpoints = device.endpoints.saturating_sub(1);
        // What the device did not give back stays in use.
        if device.held {
            device.kept.push(Arc::clone(&self.inbox));
        }
    }
}

fn snapshot(endpoint: &Endpoint) -> CapabilitySnapshot {
    CapabilitySnapshot {
        instance: endpoint.instance,
        epoch: endpoint.epoch,
        platform: Platform::current(),
        copy_mode: CopyMode::Staged,
        local: endpoint.inbox.local,
        interface: None,
        queue_assignment: QueueAssignment::KernelSelected,
        max_datagram: MAX_DATAGRAM,
        observation_points: ObservationPoints {
            send_return: false,
            recv_return: false,
        },
        clock: ClockInfo {
            domain: ClockDomain::HostMonotonic,
            epoch: ClockEpoch::new(1),
            granularity_ns: 1,
        },
        dont_fragment: CapabilityState::Active,
        tx_batch: CapabilityState::NotRequested,
        rx_batch: CapabilityState::NotRequested,
        gso: CapabilityState::NotRequested,
        gro: CapabilityState::NotRequested,
        kernel_stamps: CapabilityState::NotRequested,
        hardware_stamps: CapabilityState::NotRequested,
        busy_poll: CapabilityState::NotRequested,
        user_observations: CapabilityState::NotRequested,
        send_buffer: BufferSize::NOT_REQUESTED,
        recv_buffer: BufferSize::NOT_REQUESTED,
        multicast: None,
        enobufs_reported: false,
    }
}

impl Backend for Cable {
    type Endpoint = Endpoint;
    type TxSeat = TxSeat;
    type RxSeat = RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Endpoint, Seats<Self>), OpenError> {
        if request.multicast.is_some() || request.etf_route {
            return Err(OpenError::InvalidConfig {
                field: "multicast or etf_route",
                value: 1,
            });
        }
        {
            let mut device = lock(&self.device.0);
            if device.open_fails {
                let _ = device.ended.get_or_insert(End::Open);
                return Err(OpenError::Os {
                    operation: "open",
                    errno: EIO,
                });
            }
        }
        let shared = request.local.port() != 0 && self.has(Defect::SharedAddress);
        let inbox = self.wire.bind(request.local, shared)?;
        {
            let mut device = lock(&self.device.0);
            device.endpoints = device.endpoints.saturating_add(1);
        }
        let endpoint = Endpoint {
            inbox,
            request: *request,
            instance,
            epoch: BackendEpoch::FIRST,
            unsent: None,
            began: None,
            device: self.device.clone(),
        };
        let seats = self.seats(&endpoint);
        Ok((endpoint, seats))
    }

    fn join(
        &mut self,
        endpoint: &mut Endpoint,
        tx: TxBack<Self>,
        rx: RxBack<Self>,
    ) -> Result<(), OpenError> {
        let mine = (endpoint.instance, endpoint.epoch);
        if tx.of != mine || rx != mine {
            return Err(OpenError::HalvesNotJoined);
        }
        endpoint.unsent = Some(tx.unsent);
        Ok(())
    }

    fn reset(
        &mut self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.give_back(endpoint, report, End::Reset)
    }

    fn reopen(
        &mut self,
        endpoint: &mut Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        if endpoint
            .unsent
            .as_ref()
            .is_none_or(|unsent| !unsent.is_empty())
        {
            return Err(OpenError::ResetIncomplete);
        }
        // The old halves are gone, so only the endpoint uses its address.
        if request.local != endpoint.inbox.local {
            endpoint.inbox = self.wire.bind(request.local, false)?;
        }
        lock(&endpoint.inbox.waiting).clear();
        endpoint.epoch = endpoint.epoch.next()?;
        endpoint.request = *request;
        endpoint.unsent = None;
        endpoint.began = None;
        Ok(self.seats(endpoint))
    }

    fn retire(
        &mut self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.give_back(endpoint, report, End::Retirement)
    }

    fn poll(&mut self, now: u64) -> bool {
        let mut device = lock(&self.device.0);
        let stands = device.defect == Some(Defect::ClockOfTheHalves)
            && device.halves == 0
            && !device.trapped;
        if !stands {
            device.now = now;
        }
        let now = device.now;
        if let Some((began, why)) = device.waits
            && device.held
            && now.saturating_sub(began) >= self.bound
        {
            let why = match why {
                End::Reset if device.trapped => End::ResetAfterAgent,
                why => why,
            };
            let _ = device.ended.get_or_insert(why);
        }
        device
            .ended
            .is_none_or(|end| device.defect == Some(Defect::SilentEnd(end)))
    }
}

/// What a seat carries to the thread of its agent.
#[derive(Debug)]
struct Place {
    inbox: Arc<Inbox>,
    device: Handle,
    snapshot: CapabilitySnapshot,
}

/// What both halves have.
#[derive(Debug)]
struct Common {
    place: Place,
    /// Nothing here needs one thread. The mark keeps the halves from being
    /// `Send`, so that a driver which moves one does not compile.
    stays: PhantomData<Rc<()>>,
    failure: Cell<Option<BackendFailure>>,
}

impl Common {
    fn new(place: Place) -> Self {
        {
            let mut device = lock(&place.device.0);
            device.halves = device.halves.saturating_add(1);
        }
        Self {
            place,
            stays: PhantomData,
            failure: Cell::new(None),
        }
    }

    /// The first failure, which the handle causes. The agent asks in every
    /// duty cycle, so this is also where a trap springs.
    fn failure(&self, agent: AgentKind) -> Option<BackendFailure> {
        self.place.device.spring(agent);
        let fails = lock(&self.place.device.0)
            .failing
            .take_if(|failing| *failing == agent)
            .is_some();
        if fails && self.failure.get().is_none() {
            self.failure.set(Some(BackendFailure::Os {
                operation: "cable",
                errno: EIO,
            }));
        }
        self.failure.get()
    }

    /// [`Seat::close`]: the device can count its halves.
    fn close(&self) {
        let mut device = lock(&self.place.device.0);
        device.halves = device.halves.saturating_sub(1);
    }

    const fn of(&self) -> (InstanceId, BackendEpoch) {
        (self.place.snapshot.instance, self.place.snapshot.epoch)
    }
}

/// The seat of a [`Tx`].
#[derive(Debug)]
pub struct TxSeat {
    place: Place,
    wire: Arc<Wire>,
    request: EndpointRequest,
}

/// The seat of an [`Rx`].
#[derive(Debug)]
pub struct RxSeat(Place);

/// What a TX half leaves.
#[derive(Debug)]
pub struct Left {
    of: (InstanceId, BackendEpoch),
    unsent: VecDeque<TxEntry>,
}

impl Seat for TxSeat {
    type Half = Tx;
    type Back = Left;

    fn open(self) -> Result<Tx, OpenError> {
        Ok(Tx {
            common: Common::new(self.place),
            wire: self.wire,
            request: self.request,
            routes: Vec::new(),
            queues: Vec::new(),
            handles: 0,
            free: (0..u32::from(self.request.tx_slots.get())).rev().collect(),
            claims: 0,
            carried: 0,
        })
    }

    fn close(half: Tx) -> Left {
        half.common.close();
        let reason = ReturnReason::Reset;
        let told = !half.common.place.device.has(Defect::ForgetsUnsent);
        Left {
            of: half.common.of(),
            unsent: half
                .queues
                .iter()
                .filter(|_| told)
                .flat_map(|queue| &queue.pending)
                .map(|item| item.entry(TxItemOutcome::Returned { reason }))
                .collect(),
        }
    }
}

impl Seat for RxSeat {
    type Half = Rx;
    type Back = (InstanceId, BackendEpoch);

    fn open(self) -> Result<Rx, OpenError> {
        Ok(Rx(Common::new(self.0)))
    }

    fn close(half: Rx) -> Self::Back {
        half.0.close();
        half.0.of()
    }
}

/// A committed datagram.
#[derive(Debug)]
struct Pending {
    ticket: TxTicket,
    token: SenderToken,
    bytes: Vec<u8>,
}

impl Pending {
    /// Never longer than [`MAX_DATAGRAM`].
    fn len(&self) -> u16 {
        u16::try_from(self.bytes.len()).unwrap_or(u16::MAX)
    }

    fn entry(&self, outcome: TxItemOutcome) -> TxEntry {
        TxEntry {
            ticket: self.ticket,
            token: self.token,
            len: self.len(),
            outcome,
            late: false,
        }
    }
}

#[derive(Debug)]
struct Queue {
    id: TxQueueId,
    config: TxQueueConfig,
    destination: SocketAddr,
    pending: VecDeque<Pending>,
}

/// The TX half.
#[derive(Debug)]
pub struct Tx {
    common: Common,
    wire: Arc<Wire>,
    request: EndpointRequest,
    routes: Vec<(RouteId, SocketAddr)>,
    queues: Vec<Queue>,
    /// Routes and queues made: the generation tells their handles apart.
    handles: u32,
    free: Vec<u32>,
    /// Claims made: the generation of every slot.
    claims: u64,
    /// Datagrams sent.
    carried: u64,
}

impl Tx {
    fn queue(&mut self, id: TxQueueId) -> Result<&mut Queue, QueueError> {
        self.queues
            .iter_mut()
            .find(|queue| queue.id == id)
            .ok_or(QueueError::UnknownQueue)
    }

    fn generation(&mut self) -> Option<NonZeroU32> {
        self.handles = self.handles.checked_add(1)?;
        NonZeroU32::new(self.handles)
    }

    /// Returns pending items of `queue`, one report at a time.
    fn give_back(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
        reason: ReturnReason,
    ) -> Result<CancelOutcome, QueueError> {
        let mut writer = report.writer().ok_or(QueueError::ReportNotEmpty)?;
        let queue = self
            .queues
            .iter_mut()
            .find(|open| open.id == queue)
            .ok_or(QueueError::UnknownQueue)?;
        let mut returned = 0_u16;
        while let Some(item) = queue.pending.front() {
            let entry = item.entry(TxItemOutcome::Returned { reason });
            if writer.push(entry).is_err() {
                break;
            }
            let _ = queue.pending.pop_front();
            self.free.push(entry.ticket.id().slot());
            returned = returned.saturating_add(1);
        }
        if self.common.place.device.has(Defect::LostInReport) {
            queue.pending.clear();
        }
        Ok(CancelOutcome {
            returned,
            more: !queue.pending.is_empty(),
        })
    }
}

/// A claimed slot of a [`Tx`].
#[derive(Debug)]
pub struct Frame<'a> {
    tx: &'a mut Tx,
    queue: TxQueueId,
    slot: u32,
    generation: NonZeroU64,
    bytes: Vec<u8>,
    committed: bool,
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        if !self.committed && !self.tx.common.place.device.has(Defect::SlotLost) {
            self.tx.free.push(self.slot);
        }
    }
}

impl TxFrame for Frame<'_> {
    fn capacity(&self) -> usize {
        self.bytes.len()
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn commit(mut self, commit: Commit) -> Result<TxTicket, CommitRejected<Self>> {
        let capacity = self.bytes.len();
        let error = match commit.len {
            0 => Some(CommitError::Empty),
            len if len > capacity => Some(CommitError::LengthExceedsClaim { len, capacity }),
            _ if !commit.options.is_none() => Some(CommitError::UnsupportedOption),
            _ => None,
        };
        if let Some(error) = error {
            return Err(CommitRejected { frame: self, error });
        }
        let (instance, epoch) = self.tx.common.of();
        let ticket = TxTicket::new(SubmissionId::new(
            instance,
            epoch,
            self.slot,
            self.generation,
        ));
        let mut bytes = std::mem::take(&mut self.bytes);
        bytes.truncate(commit.len);
        let id = self.queue;
        let Ok(queue) = self.tx.queue(id) else {
            let error = CommitError::UnknownQueue;
            return Err(CommitRejected { frame: self, error });
        };
        queue.pending.push_back(Pending {
            ticket,
            token: commit.token,
            bytes,
        });
        self.committed = true;
        Ok(ticket)
    }
}

impl TxBackend for Tx {
    type Frame<'a> = Frame<'a>;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Frame<'_>, ClaimError> {
        if self.common.place.device.link_down() {
            return Err(ClaimError::NotActive);
        }
        let open = self.queue(queue).map_err(|_| ClaimError::UnknownQueue)?;
        let (most, waiting) = (open.config.max_pending.get(), open.pending.len());
        if len == 0 {
            return Err(ClaimError::Empty);
        }
        if len > usize::from(MAX_DATAGRAM) {
            return Err(ClaimError::TooLarge {
                len,
                max: MAX_DATAGRAM,
            });
        }
        if waiting >= usize::from(most) {
            return Err(ClaimError::QueueFull { max_pending: most });
        }
        let next = self.claims.checked_add(1).and_then(NonZeroU64::new);
        let generation = next.ok_or(ClaimError::IdentityExhausted)?;
        let slot = self.free.pop().ok_or(ClaimError::PoolExhausted)?;
        self.claims = generation.get();
        Ok(Frame {
            tx: self,
            queue,
            slot,
            generation,
            bytes: vec![0; len],
            committed: false,
        })
    }

    fn flush<G: SenderGate>(
        &mut self,
        request: FlushRequest,
        gate: &mut G,
        report: &mut TxReport,
    ) -> FlushOutcome {
        let mut outcome = FlushOutcome {
            submitted: 0,
            bytes: 0,
            spent: Spent::default(),
            stop: FlushStop::Exposed,
        };
        let (source, epoch) = (
            self.common.place.inbox.local,
            self.common.place.snapshot.epoch,
        );
        let Some(mut writer) = report.writer() else {
            outcome.stop = FlushStop::ReportNotEmpty;
            return outcome;
        };
        let found = self.queues.iter_mut().find(|open| open.id == request.queue);
        let Some(queue) = found else {
            outcome.stop = FlushStop::Queue(QueueError::UnknownQueue);
            return outcome;
        };
        if let Some(failure) = self.common.failure.get() {
            outcome.stop = FlushStop::Failed(failure);
            return outcome;
        }
        let most = TX_REPORT_CAPACITY.min(usize::from(request.max_datagrams.get()));
        let (mut tokens, mut lengths) = (Vec::new(), Vec::new());
        // A head prefix within `max_bytes`, that many bytes included.
        let mut room = request.max_bytes;
        for item in queue.pending.iter().take(most) {
            let Some(left) = room.checked_sub(u32::from(item.len())) else {
                break;
            };
            room = left;
            tokens.push(item.token);
            lengths.push(item.len());
        }
        let offered = tokens.len();
        let device = &self.common.place.device;
        let asks = device.has(Defect::AsksWithoutLink) && offered > 0;
        if device.link_down() && !asks {
            let reason = ReturnReason::LinkDown;
            for item in queue.pending.drain(..offered) {
                let entry = item.entry(TxItemOutcome::Returned { reason });
                let _ = writer.push(entry);
                self.free.push(entry.ticket.id().slot());
            }
            outcome.stop = FlushStop::Queue(QueueError::NotActive);
            return outcome;
        }
        if offered == 0 {
            outcome.stop = queue.pending.front().map_or(FlushStop::QueueEmpty, |item| {
                FlushStop::HeadExceedsBudget {
                    head_len: item.len(),
                }
            });
            return outcome;
        }
        let decision = gate.check(&Exposure {
            authority: queue.config.authority,
            route: queue.config.route,
            epoch,
            tokens: &tokens,
            lengths: &lengths,
        });
        let permitted = match decision {
            // A broken gate: nothing is exposed, as after a denial.
            GateDecision::Permit { count } if usize::from(count.get()) > offered => {
                outcome.stop = FlushStop::GateError {
                    permitted: count.get(),
                    offered: u16::try_from(offered).unwrap_or(u16::MAX),
                };
                if device.has(Defect::BrokenGate) {
                    offered
                } else {
                    0
                }
            }
            GateDecision::Permit { count } => usize::from(count.get()),
            GateDecision::Deny => {
                outcome.stop = FlushStop::GateDenied;
                0
            }
        };
        // The report has room for every candidate: at most its capacity.
        let tires = device.has(Defect::Tires);
        let mut leaving = Vec::with_capacity(permitted);
        for item in queue.pending.drain(..permitted) {
            let entry = item.entry(TxItemOutcome::Submitted {
                release: Release::AtSubmission,
            });
            let _ = writer.push(entry);
            outcome.submitted = outcome.submitted.saturating_add(1);
            outcome.bytes = outcome.bytes.saturating_add(u32::from(entry.len));
            self.free.push(entry.ticket.id().slot());
            self.carried = self.carried.saturating_add(1);
            if !tires || self.carried <= 1_000 {
                leaving.push(item.bytes);
            }
        }
        if device.has(Defect::LastFirst) {
            leaving.reverse();
        }
        for bytes in leaving {
            self.wire.carry(source, queue.destination, bytes);
        }
        let cause = if permitted == 0 {
            PendingCause::GateDenied
        } else {
            PendingCause::NotAttempted
        };
        for item in queue.pending.iter().take(offered.saturating_sub(permitted)) {
            let _ = writer.push(item.entry(TxItemOutcome::Pending { cause }));
        }
        outcome.spent = Spent {
            datagrams: u32::from(outcome.submitted),
            bytes: u64::from(outcome.bytes),
            ops: 1,
        };
        outcome
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        _budget: Budget,
        _handler: &mut H,
    ) -> CompletionOutcome {
        CompletionOutcome::default()
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        self.give_back(queue, report, ReturnReason::Cancelled)
    }
}

impl TxHalf for Tx {
    fn capabilities(&self) -> &CapabilitySnapshot {
        &self.common.place.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.common.failure(AgentKind::Sender)
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        if destination.is_ipv4() != self.common.place.inbox.local.is_ipv4() {
            return Err(RouteError::FamilyMismatch);
        }
        if destination.port() == 0 || destination.ip().is_multicast() {
            return Err(RouteError::Unsupported);
        }
        if self.routes.len() >= usize::from(self.request.max_routes.get()) {
            return Err(RouteError::RouteLimit);
        }
        let generation = self.generation().ok_or(RouteError::IdentityExhausted)?;
        let route = RouteId::new(self.common.place.snapshot.epoch, 0, generation);
        self.routes.push((route, destination));
        Ok(route)
    }

    fn remove_route(&mut self, route: RouteId) -> Result<(), RouteError> {
        if !self.routes.iter().any(|(id, _)| *id == route) {
            return Err(RouteError::Unknown);
        }
        if self.queues.iter().any(|queue| queue.config.route == route) {
            return Err(RouteError::InUse);
        }
        self.routes.retain(|(id, _)| *id != route);
        Ok(())
    }

    fn open_queue(&mut self, config: TxQueueConfig) -> Result<TxQueueId, QueueError> {
        let known = self.routes.iter().find(|(id, _)| *id == config.route);
        let destination = known.ok_or(QueueError::RouteUnknown)?.1;
        if config.etf.is_some() {
            return Err(QueueError::EtfUnavailable {
                reason: Reason::LibraryApi,
            });
        }
        if self.queues.len() >= usize::from(self.request.max_queues.get()) {
            return Err(QueueError::QueueLimit);
        }
        let promised = self.queues.iter().fold(0_u32, |sum, queue| {
            sum.saturating_add(u32::from(queue.config.max_pending.get()))
        });
        let free = u32::from(self.request.tx_slots.get()).saturating_sub(promised);
        let requested = u32::from(config.max_pending.get());
        if requested > free {
            return Err(QueueError::OverCommitted { requested, free });
        }
        let generation = self.generation().ok_or(QueueError::IdentityExhausted)?;
        let id = TxQueueId::new(self.common.place.snapshot.epoch, 0, generation);
        self.queues.push(Queue {
            id,
            config,
            destination,
            pending: VecDeque::new(),
        });
        Ok(id)
    }

    fn close_queue(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        let outcome = self.give_back(queue, report, ReturnReason::QueueClosed)?;
        if !outcome.more {
            self.queues.retain(|open| open.id != queue);
        }
        Ok(outcome)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.queue(queue).map(|_| ())
    }
}

/// The RX half.
#[derive(Debug)]
pub struct Rx(Common);

impl RxBackend for Rx {
    fn poll_rx<H: RxHandler>(&mut self, budget: Budget, handler: &mut H) -> RxOutcome {
        let mut outcome = RxOutcome {
            delivered: 0,
            dropped: 0,
            spent: Spent::default(),
            stop: RxStop::Budget,
        };
        if let Some(failure) = self.0.failure.get() {
            outcome.stop = RxStop::Failed(failure);
            return outcome;
        }
        // A receive happens only with room for the longest datagram, so the
        // payload never exceeds the budget.
        let on = self.0.place.device.has(Defect::PollsOn);
        while outcome.spent.datagrams < budget.datagrams()
            && (on || outcome.spent.ops < budget.ops())
            && budget.bytes().saturating_sub(outcome.spent.bytes) >= u64::from(MAX_DATAGRAM)
        {
            outcome.spent.ops = outcome.spent.ops.saturating_add(1);
            let next = lock(&self.0.place.inbox.waiting).pop_front();
            let Some((source, bytes)) = next else {
                outcome.stop = RxStop::WouldBlock;
                break;
            };
            outcome.delivered = outcome.delivered.saturating_add(1);
            outcome.spent.datagrams = outcome.spent.datagrams.saturating_add(1);
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            outcome.spent.bytes = outcome.spent.bytes.saturating_add(len);
            let epoch = self.0.place.snapshot.epoch;
            let lent = RxDatagram::new(&bytes, source, PathId::new(0), epoch, None);
            if handler.datagram(lent).is_break() {
                outcome.stop = RxStop::HandlerStopped;
                break;
            }
        }
        outcome
    }
}

impl RxHalf for Rx {
    fn capabilities(&self) -> &CapabilitySnapshot {
        &self.0.place.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.0.failure(AgentKind::Receiver)
    }

    fn max_datagram(&self) -> u16 {
        MAX_DATAGRAM
    }

    /// Never called: the half does not share.
    fn shared_recv_failed(&mut self, _errno: Errno) {}
}
