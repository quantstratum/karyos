// SPDX-License-Identifier: Apache-2.0

//! A device in memory with one port, and the network between such devices.
//!
//! The device sends a datagram at the flush and says in the next poll for the
//! completions that it is done with the slot. [`Control`] causes its faults from
//! any thread.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use karyos_io::backend::driver::{
    Backend, BackendCounter, CapabilitySnapshot, ClockInfo, ContractVersion, EndpointRequest,
    Progress, RxBack, RxHalf, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    BackendEpoch, BackendFailure, BorrowError, BorrowRejected, Budget, CancelOutcome,
    CapabilityState, ClaimError, ClockDomain, ClockEpoch, Commit, CommitError, CommitRejected,
    CompletionHandler, CompletionOutcome, Exposure, FlushOutcome, FlushRequest, FlushStop,
    GateDecision, Handoff, InstanceId, OpenError, PathId, PendingCause, QueueError, Reason,
    Release, ReturnReason, RouteError, RouteId, RxBackend, RxDatagram, RxHandler, RxOutcome,
    RxStop, SenderGate, SenderToken, Spent, SubmissionId, TX_REPORT_CAPACITY, TxBackend, TxEntry,
    TxEvent, TxFrame, TxItemOutcome, TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::EtfDrainError;
use karyos_io::sockets::errqueue::ErrEntry;
use karyos_io::sockets::ops::{Errno, RecvResult, SharedRecv};
use karyos_sys::log_buffer::ReadLease;

/// The entries of a report in contract 1. A backend can have an array of this length.
const _: () = assert!(TX_REPORT_CAPACITY == 64);

/// The longest datagram.
const MAX_DATAGRAM: u16 = 1472;
/// The first port that the device chooses when a request names none.
const FIRST_PORT: u16 = 40_000;
/// Datagrams that wait in one endpoint; more are lost, as on a network.
const INBOX: usize = 4096;
/// The most that one [`Backend::poll`] adds to the clock of the device, in
/// nanoseconds: a host that stands still does not use up a bound.
const MAX_STEP: u64 = 10_000_000;
/// Linux and macOS number.
const EIO: i32 = 5;

/// Locks, also after a panic elsewhere: every change under these locks is
/// complete before the next call can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one endpoint received and did not lend yet. Its address is in use as
/// long as the endpoint, a seat, a half or a receive handle has it.
#[derive(Debug)]
struct Inbox {
    local: SocketAddr,
    waiting: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
}

/// What connects the ports.
#[derive(Debug, Clone, Default)]
pub struct Network(Arc<Mutex<BTreeMap<SocketAddr, Weak<Inbox>>>>);

impl Network {
    /// A new port, whose device gives its memory back within `bound` or never.
    #[must_use]
    pub fn port(&self, bound: Duration) -> Port {
        Port {
            network: self.clone(),
            control: Control::default(),
            bound: u64::try_from(bound.as_nanos()).unwrap_or(u64::MAX),
            blocks: Vec::new(),
            kept: Sums::default(),
        }
    }

    fn bind(&self, local: SocketAddr) -> Result<Arc<Inbox>, OpenError> {
        let mut bound = lock(&self.0);
        bound.retain(|_, inbox| inbox.strong_count() > 0);
        let ports = match local.port() {
            0 => FIRST_PORT..=u16::MAX,
            port => port..=port,
        };
        let free = ports
            .map(|port| SocketAddr::new(local.ip(), port))
            .find(|address| !bound.contains_key(address))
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

/// One of the two halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The TX half.
    Tx,
    /// The RX half.
    Rx,
}

/// What runs once on the thread of a half.
type Trap = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Device {
    /// The driver clock from one [`Backend::poll`] to the next, of which each one
    /// counts for [`MAX_STEP`] at most.
    now: u64,
    /// The driver clock of the last one.
    polled: u64,
    /// No memory comes back.
    held: bool,
    /// When the oldest reset or retirement that waits began.
    waits: Option<u64>,
    link_down: bool,
    full: bool,
    open_fails: bool,
    work: bool,
    fails: Option<Side>,
    trap: Option<(Side, Trap)>,
    /// Nothing is left to serve.
    ended: bool,
}

/// Causes the faults of one port.
#[derive(Clone, Default)]
pub struct Control(Arc<Mutex<Device>>);

impl fmt::Debug for Control {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Control").finish_non_exhaustive()
    }
}

impl Control {
    /// The port ends by itself.
    pub fn end(&self) {
        lock(&self.0).ended = true;
    }

    /// The next open fails, and the port ends with it.
    pub fn fail_open(&self) {
        lock(&self.0).open_fails = true;
    }

    /// Nothing is free for one more endpoint.
    pub fn fill(&self) {
        lock(&self.0).full = true;
    }

    /// The device holds its memory, or gives it back.
    pub fn hold(&self, held: bool) {
        let mut device = lock(&self.0);
        device.held = held;
        if !held {
            device.waits = None;
        }
    }

    /// The link goes down, or comes back.
    pub fn link(&self, down: bool) {
        lock(&self.0).link_down = down;
    }

    /// A TX half has work that waits for a poll of the completions.
    pub fn give_work(&self) {
        lock(&self.0).work = true;
    }

    /// Whether that work is done.
    #[must_use]
    pub fn work_done(&self) -> bool {
        !lock(&self.0).work
    }

    /// The next half of `side` that is asked for its failure has one.
    pub fn fail(&self, side: Side) {
        lock(&self.0).fails = Some(side);
    }

    /// Runs `trap` once on the thread of a half of `side`.
    pub fn trap(&self, side: Side, trap: impl FnOnce() + Send + 'static) {
        lock(&self.0).trap = Some((side, Box::new(trap)));
    }
}

/// What one half counts. The thread of its agent alone writes it.
#[derive(Debug)]
struct Block {
    side: Side,
    /// Datagrams that the half sent, or handed over.
    carried: AtomicU64,
    /// Datagrams that are committed and wait in a queue of the half.
    waiting: AtomicU64,
    /// The half is gone, and nothing writes the others any more.
    gone: AtomicBool,
}

/// The writing end of a [`Block`]. It goes with a seat into its half, and says
/// when that is gone: after a close, after a drop, and when no agent opened it.
#[derive(Debug)]
struct Counts(Arc<Block>);

impl Counts {
    fn carried(&self, more: u64) {
        let before = self.0.carried.load(Ordering::Relaxed);
        let now = before.saturating_add(more);
        self.0.carried.store(now, Ordering::Relaxed);
    }

    fn waiting(&self, now: u64) {
        self.0.waiting.store(now, Ordering::Relaxed);
    }
}

impl Drop for Counts {
    fn drop(&mut self) {
        // The final values are there: each call of the half stored its own.
        self.0.gone.store(true, Ordering::Release);
    }
}

/// Sums over halves. No number of words of 64 bits that fits in memory is too much
/// for them.
#[derive(Debug, Clone, Copy, Default)]
struct Sums {
    sent: u128,
    received: u128,
}

impl Sums {
    fn add(&mut self, block: &Block) {
        let sum = match block.side {
            Side::Tx => &mut self.sent,
            Side::Rx => &mut self.received,
        };
        let carried = u128::from(block.carried.load(Ordering::Relaxed));
        *sum = sum.saturating_add(carried);
    }
}

/// The backend.
#[derive(Debug)]
pub struct Port {
    network: Network,
    control: Control,
    /// How long a reset or a retirement may wait, in nanoseconds.
    bound: u64,
    /// One for each half that is not known to be gone.
    blocks: Vec<Arc<Block>>,
    /// What the halves that are gone have counted.
    kept: Sums,
}

impl Port {
    /// What causes the faults of this port.
    #[must_use]
    pub fn control(&self) -> Control {
        self.control.clone()
    }

    /// Takes the totals of the halves that are gone, once.
    fn keep(&mut self) {
        let kept = &mut self.kept;
        self.blocks.retain(|block| {
            let gone = block.gone.load(Ordering::Acquire);
            if gone {
                kept.add(block);
            }
            !gone
        });
    }

    fn counts(&mut self, side: Side) -> Counts {
        let block = Arc::new(Block {
            side,
            carried: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            gone: AtomicBool::new(false),
        });
        self.blocks.push(Arc::clone(&block));
        Counts(block)
    }

    fn seats(&mut self, endpoint: &Endpoint) -> Seats<Self> {
        let mut place = |side| Place {
            inbox: Arc::clone(&endpoint.inbox),
            control: self.control.clone(),
            snapshot: endpoint.snapshot,
            counts: self.counts(side),
        };
        let (tx, rx) = (place(Side::Tx), place(Side::Rx));
        Seats {
            tx: TxSeat {
                place: tx,
                network: self.network.clone(),
                limits: endpoint.limits,
            },
            rx: RxSeat(rx),
            capabilities: endpoint.snapshot,
        }
    }

    /// One step of a reset or a retirement.
    fn give_back(
        &self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        let unsent = endpoint.unsent.as_mut().ok_or(OpenError::HalvesNotJoined)?;
        let Some(mut writer) = report.writer() else {
            return Ok(Progress::More);
        };
        while let Some(entry) = unsent.pop_front() {
            if let Err(entry) = writer.push(entry) {
                unsent.push_front(entry);
                return Ok(Progress::More);
            }
        }
        let mut device = lock(&self.control.0);
        if !device.held {
            return Ok(Progress::Done);
        }
        let now = device.now;
        let began = *endpoint.began.get_or_insert(now);
        device.waits = Some(device.waits.map_or(began, |oldest| oldest.min(began)));
        if device.ended || now.saturating_sub(began) >= self.bound {
            return Err(OpenError::BoundExpired);
        }
        Ok(Progress::NotYet)
    }
}

/// What a request says of the tables of an endpoint.
#[derive(Debug, Clone, Copy)]
struct Limits {
    slots: u16,
    queues: u16,
    routes: u16,
}

/// The parts of `request` that a port keeps.
fn limits_of(request: &EndpointRequest) -> Result<Limits, OpenError> {
    if let Some(multicast) = request.multicast {
        return Err(OpenError::InvalidConfig {
            field: "multicast",
            value: u64::from(multicast.group.is_multicast()),
        });
    }
    if let Some(group_tx) = request.group_tx {
        return Err(OpenError::InvalidConfig {
            field: "group_tx",
            value: u64::from(group_tx.ttl),
        });
    }
    if request.etf_route {
        return Err(OpenError::InvalidConfig {
            field: "etf_route",
            value: 1,
        });
    }
    Ok(Limits {
        slots: request.tx_slots.get(),
        queues: request.max_queues.get(),
        routes: request.max_routes.get(),
    })
}

fn snapshot(instance: InstanceId, epoch: BackendEpoch, local: SocketAddr) -> CapabilitySnapshot {
    let clock = ClockInfo::new(ClockDomain::HostMonotonic, ClockEpoch::new(1), 1);
    let mut snapshot = CapabilitySnapshot::new(instance, epoch, local, MAX_DATAGRAM, clock);
    snapshot.dont_fragment = CapabilityState::Active;
    snapshot
}

/// How far a joined endpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Joined,
    Resetting,
    Reset,
}

/// What the conductor keeps of an endpoint.
#[derive(Debug)]
pub struct Endpoint {
    inbox: Arc<Inbox>,
    snapshot: CapabilitySnapshot,
    limits: Limits,
    /// What the TX half left, once the halves are joined.
    unsent: Option<VecDeque<TxEntry>>,
    stage: Stage,
    /// When the reset or the retirement began to wait.
    began: Option<u64>,
}

impl Backend for Port {
    // The numbers, and never the constant of the core: ADR-0147 rule 3.
    const CONTRACT: ContractVersion = ContractVersion::new(1, 0);

    type Endpoint = Endpoint;
    type TxSeat = TxSeat;
    type RxSeat = RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Endpoint, Seats<Self>), OpenError> {
        let limits = limits_of(request)?;
        {
            let mut device = lock(&self.control.0);
            if device.full {
                return Err(OpenError::NoCapacity);
            }
            if device.open_fails {
                device.ended = true;
                return Err(OpenError::Os {
                    operation: "open",
                    errno: EIO,
                });
            }
        }
        let inbox = self.network.bind(request.local)?;
        let snapshot = snapshot(instance, BackendEpoch::FIRST, inbox.local);
        snapshot.check_required(request.require)?;
        let endpoint = Endpoint {
            inbox,
            snapshot,
            limits,
            unsent: None,
            stage: Stage::Joined,
            began: None,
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
        let mine = (endpoint.snapshot.instance, endpoint.snapshot.epoch);
        if tx.of != mine || rx != mine {
            return Err(OpenError::HalvesNotJoined);
        }
        endpoint.unsent = Some(tx.unsent);
        endpoint.stage = Stage::Joined;
        Ok(())
    }

    fn reset(
        &mut self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        let progress = self.give_back(endpoint, report)?;
        endpoint.stage = if progress == Progress::Done {
            Stage::Reset
        } else {
            Stage::Resetting
        };
        Ok(progress)
    }

    fn reopen(
        &mut self,
        endpoint: &mut Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        if endpoint.stage != Stage::Reset {
            return Err(OpenError::ResetIncomplete);
        }
        let limits = limits_of(request)?;
        // The old halves are gone, so only the endpoint uses its address.
        let inbox = if request.local == endpoint.inbox.local {
            Arc::clone(&endpoint.inbox)
        } else {
            self.network.bind(request.local)?
        };
        let epoch = endpoint.snapshot.epoch.next()?;
        let snapshot = snapshot(endpoint.snapshot.instance, epoch, inbox.local);
        snapshot.check_required(request.require)?;
        lock(&inbox.waiting).clear();
        *endpoint = Endpoint {
            inbox,
            snapshot,
            limits,
            unsent: None,
            stage: Stage::Joined,
            began: None,
        };
        Ok(self.seats(endpoint))
    }

    fn retire(
        &mut self,
        endpoint: &mut Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        if endpoint.stage == Stage::Resetting {
            return Err(OpenError::ResetIncomplete);
        }
        self.give_back(endpoint, report)
    }

    fn poll(&mut self, now: u64) -> bool {
        // Here too, so that the blocks do not wait for somebody who reads them.
        self.keep();
        let mut device = lock(&self.control.0);
        let step = now.saturating_sub(device.polled).min(MAX_STEP);
        device.polled = now;
        device.now = device.now.saturating_add(step);
        if let Some(began) = device.waits
            && device.held
            && device.now.saturating_sub(began) >= self.bound
        {
            device.ended = true;
        }
        !device.ended
    }

    /// The driver waits for a half without a bound.
    fn detach_bound(&self) -> Option<Duration> {
        None
    }

    /// An endpoint gets only what goes to its own address.
    fn isolates_paths(&self) -> bool {
        true
    }

    /// The device has no clock that the gate knows.
    fn supports_managed_guards(&self) -> bool {
        false
    }

    fn backend_counters(&self) -> Vec<BackendCounter> {
        vec![
            BackendCounter::event("datagrams sent"),
            BackendCounter::event("datagrams received"),
            BackendCounter::gauge("datagrams waiting"),
            BackendCounter::gauge("counters overflowed"),
        ]
    }

    /// A sum that does not fit leaves its place as it was, and the last gauge says
    /// so.
    fn read_backend_counters(&mut self, values: &mut [u64]) {
        self.keep();
        let (mut sums, mut waiting) = (self.kept, 0_u128);
        for block in &self.blocks {
            sums.add(block);
            waiting = waiting.saturating_add(u128::from(block.waiting.load(Ordering::Relaxed)));
        }
        let sums = [sums.sent, sums.received, waiting].map(|sum| u64::try_from(sum).ok());
        let overflowed = u64::from(sums.contains(&None));
        for (value, now) in values
            .iter_mut()
            .zip(sums.into_iter().chain([Some(overflowed)]))
        {
            if let Some(now) = now {
                *value = now;
            }
        }
    }
}

/// What a seat carries to the thread of its agent.
#[derive(Debug)]
struct Place {
    inbox: Arc<Inbox>,
    control: Control,
    snapshot: CapabilitySnapshot,
    counts: Counts,
}

/// What both halves have.
#[derive(Debug)]
struct Common {
    place: Place,
    failure: Cell<Option<BackendFailure>>,
    /// Keeps the halves from being `Send`, which the contract does not ask for.
    stays: PhantomData<Rc<()>>,
}

impl Common {
    const fn new(place: Place) -> Self {
        Self {
            place,
            failure: Cell::new(None),
            stays: PhantomData,
        }
    }

    const fn of(&self) -> (InstanceId, BackendEpoch) {
        (self.place.snapshot.instance, self.place.snapshot.epoch)
    }

    /// Keeps the first failure.
    fn fail(&self, errno: i32) {
        if self.failure.get().is_none() {
            self.failure.set(Some(BackendFailure::Os {
                operation: "port",
                errno,
            }));
        }
    }

    /// The agent asks in every duty cycle, so this is also where a trap runs.
    fn failure(&self, side: Side) -> Option<BackendFailure> {
        let trap = lock(&self.place.control.0)
            .trap
            .take_if(|(of, _)| *of == side);
        if let Some((_, trap)) = trap {
            trap();
        }
        let fails = lock(&self.place.control.0).fails.take_if(|of| *of == side);
        if fails.is_some() {
            self.fail(EIO);
        }
        self.failure.get()
    }
}

/// The seat of a [`Tx`].
#[derive(Debug)]
pub struct TxSeat {
    place: Place,
    network: Network,
    limits: Limits,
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
            network: self.network,
            limits: self.limits,
            routes: Vec::new(),
            queues: Vec::new(),
            handles: 0,
            free: (0..u32::from(self.limits.slots)).rev().collect(),
            sent: VecDeque::new(),
            claims: 0,
        })
    }

    /// Everything that was flushed has left the device, so no report names it.
    fn close(half: Tx) -> Left {
        let reason = ReturnReason::Reset;
        Left {
            of: half.common.of(),
            unsent: half
                .queues
                .iter()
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
        half.0.of()
    }
}

/// A committed datagram, never longer than [`MAX_DATAGRAM`].
#[derive(Debug)]
struct Pending {
    ticket: TxTicket,
    token: SenderToken,
    len: u16,
    bytes: Vec<u8>,
}

impl Pending {
    const fn entry(&self, outcome: TxItemOutcome) -> TxEntry {
        TxEntry {
            ticket: self.ticket,
            token: self.token,
            len: self.len,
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
    /// A close has begun and has items left to return.
    closing: bool,
}

/// The TX half.
#[derive(Debug)]
pub struct Tx {
    common: Common,
    network: Network,
    limits: Limits,
    routes: Vec<(RouteId, SocketAddr)>,
    queues: Vec<Queue>,
    /// Routes and queues made: the generation tells their handles apart.
    handles: u32,
    free: Vec<u32>,
    /// Sent, and not reported as released yet.
    sent: VecDeque<(SubmissionId, SenderToken)>,
    /// Claims made: the generation of every slot.
    claims: u64,
}

impl Tx {
    /// The queue `id`, unless it is closed or closing.
    fn queue(&mut self, id: TxQueueId) -> Result<&mut Queue, QueueError> {
        self.queues
            .iter_mut()
            .find(|queue| queue.id == id && !queue.closing)
            .ok_or(QueueError::UnknownQueue)
    }

    /// Counts what waits in the queues now, after a call that changed it.
    fn count_waiting(&self) {
        let waiting = self.queues.iter().fold(0_usize, |sum, queue| {
            sum.saturating_add(queue.pending.len())
        });
        let waiting = u64::try_from(waiting).unwrap_or(u64::MAX);
        self.common.place.counts.waiting(waiting);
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
        let more = !queue.pending.is_empty();
        self.count_waiting();
        Ok(CancelOutcome { returned, more })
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
        if !self.committed {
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
        // Taken apart: a new field is something that a backend has to obey.
        let Commit {
            len,
            token,
            options,
        } = commit;
        let (instance, epoch) = self.tx.common.of();
        let ticket = TxTicket::new(SubmissionId::new(
            instance,
            epoch,
            self.slot,
            self.generation,
        ));
        let (id, capacity) = (self.queue, self.capacity());
        let error = match (u16::try_from(len), self.tx.queue(id)) {
            (_, Err(_)) => CommitError::UnknownQueue,
            (Ok(0), _) => CommitError::Empty,
            (Ok(short), Ok(queue)) if len <= capacity => {
                if options.is_none() {
                    let mut bytes = std::mem::take(&mut self.bytes);
                    bytes.truncate(len);
                    queue.pending.push_back(Pending {
                        ticket,
                        token,
                        len: short,
                        bytes,
                    });
                    self.committed = true;
                    self.tx.count_waiting();
                    return Ok(ticket);
                }
                CommitError::UnsupportedOption
            }
            _ => CommitError::LengthExceedsClaim { len, capacity },
        };
        Err(CommitRejected { frame: self, error })
    }
}

impl TxBackend for Tx {
    type Frame<'a> = Frame<'a>;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Frame<'_>, ClaimError> {
        if lock(&self.common.place.control.0).link_down {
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
        // Taken apart, as a commit.
        let FlushRequest {
            queue,
            max_datagrams,
            max_bytes,
        } = request;
        let mut outcome = FlushOutcome {
            submitted: 0,
            bytes: 0,
            spent: Spent {
                datagrams: 0,
                bytes: 0,
                ops: 0,
            },
            stop: FlushStop::Exposed,
        };
        let Some(mut writer) = report.writer() else {
            outcome.stop = FlushStop::ReportNotEmpty;
            return outcome;
        };
        let mut open = self.queues.iter_mut();
        let Some(queue) = open.find(|open| open.id == queue && !open.closing) else {
            outcome.stop = FlushStop::Queue(QueueError::UnknownQueue);
            return outcome;
        };
        if let Some(failure) = self.common.failure.get() {
            outcome.stop = FlushStop::Failed(failure);
            return outcome;
        }
        let most = TX_REPORT_CAPACITY.min(usize::from(max_datagrams.get()));
        let (mut tokens, mut lengths) = (Vec::new(), Vec::new());
        // A head prefix within `max_bytes`, that many bytes included.
        let mut room = max_bytes;
        for item in queue.pending.iter().take(most) {
            let Some(left) = room.checked_sub(u32::from(item.len)) else {
                break;
            };
            room = left;
            tokens.push(item.token);
            lengths.push(item.len);
        }
        let offered = tokens.len();
        if lock(&self.common.place.control.0).link_down {
            let reason = ReturnReason::LinkDown;
            for item in queue.pending.drain(..offered) {
                let entry = item.entry(TxItemOutcome::Returned { reason });
                let _ = writer.push(entry);
                self.free.push(entry.ticket.id().slot());
            }
            outcome.stop = FlushStop::Queue(QueueError::NotActive);
            self.count_waiting();
            return outcome;
        }
        if offered == 0 {
            outcome.stop = queue.pending.front().map_or(FlushStop::QueueEmpty, |item| {
                FlushStop::HeadExceedsBudget { head_len: item.len }
            });
            return outcome;
        }
        let decision = gate.check(&Exposure {
            authority: queue.config.authority,
            route: queue.config.route,
            epoch: self.common.place.snapshot.epoch,
            tokens: &tokens,
            lengths: &lengths,
        });
        // No wildcard: a new decision is one that a backend has to follow.
        let (permitted, stop) = match decision {
            GateDecision::Permit { count } if usize::from(count.get()) > offered => {
                let offered = u16::try_from(offered).unwrap_or(u16::MAX);
                let permitted = count.get();
                (0, FlushStop::GateError { permitted, offered })
            }
            GateDecision::Permit { count } => (count.get(), FlushStop::Exposed),
            GateDecision::Deny => (0, FlushStop::GateDenied),
        };
        outcome.stop = stop;
        // The report has room for every candidate: at most its capacity.
        let source = self.common.place.inbox.local;
        for item in queue.pending.drain(..usize::from(permitted)) {
            let _ = writer.push(item.entry(TxItemOutcome::Submitted {
                release: Release::Deferred,
            }));
            outcome.submitted = outcome.submitted.saturating_add(1);
            outcome.bytes = outcome.bytes.saturating_add(u32::from(item.len));
            self.sent.push_back((item.ticket.id(), item.token));
            self.network.carry(source, queue.destination, item.bytes);
        }
        for item in queue.pending.iter().take(offered - usize::from(permitted)) {
            let cause = if permitted == 0 {
                PendingCause::GateDenied
            } else {
                PendingCause::NotAttempted
            };
            let _ = writer.push(item.entry(TxItemOutcome::Pending { cause }));
        }
        self.common.place.counts.carried(u64::from(permitted));
        self.count_waiting();
        outcome.spent = Spent {
            datagrams: u32::from(outcome.submitted),
            bytes: u64::from(outcome.bytes),
            ops: 1,
        };
        if permitted > 0 {
            // The device has no clock that the gate knows.
            gate.handed_over(Handoff {
                t0: None,
                t1: None,
                count: permitted,
            });
        }
        outcome
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut H,
    ) -> CompletionOutcome {
        let mut outcome = CompletionOutcome {
            events: 0,
            spent: Spent {
                datagrams: 0,
                bytes: 0,
                ops: 0,
            },
        };
        while outcome.spent.datagrams < budget.datagrams() {
            let Some((id, token)) = self.sent.pop_front() else {
                break;
            };
            self.free.push(id.slot());
            handler.event(TxEvent::Released { id, token });
            outcome.events = outcome.events.saturating_add(1);
            outcome.spent.datagrams = outcome.spent.datagrams.saturating_add(1);
        }
        let mut device = lock(&self.common.place.control.0);
        if device.work && budget.ops() > 0 {
            device.work = false;
            outcome.spent.ops = 1;
        }
        outcome
    }

    fn cancel_pending(
        &mut self,
        queue: TxQueueId,
        report: &mut TxReport,
    ) -> Result<CancelOutcome, QueueError> {
        if report.is_empty() {
            let _ = self.queue(queue)?;
        }
        self.give_back(queue, report, ReturnReason::Cancelled)
    }

    /// Copies, so the lease ends here.
    fn submit_borrowed(
        &mut self,
        queue: TxQueueId,
        lease: ReadLease,
        token: SenderToken,
        options: TxOptions,
    ) -> Result<TxTicket, BorrowRejected> {
        let len = lease.len();
        let error = match self.claim_tx(queue, len) {
            Err(error) => BorrowError::Claim(error),
            Ok(mut frame) => match lease.copy_to(frame.bytes_mut()) {
                Err(error) => BorrowError::Copy(error),
                Ok(_) => match frame.commit(Commit {
                    len,
                    token,
                    options,
                }) {
                    Ok(ticket) => return Ok(ticket),
                    Err(rejected) => BorrowError::Commit(rejected.error),
                },
            },
        };
        Err(BorrowRejected { lease, error })
    }
}

impl TxHalf for Tx {
    fn capabilities(&self) -> &CapabilitySnapshot {
        &self.common.place.snapshot
    }

    fn failure(&self) -> Option<BackendFailure> {
        self.common.failure(Side::Tx)
    }

    fn add_route(&mut self, destination: SocketAddr) -> Result<RouteId, RouteError> {
        if destination.is_ipv4() != self.common.place.inbox.local.is_ipv4() {
            return Err(RouteError::FamilyMismatch);
        }
        if destination.port() == 0 || destination.ip().is_multicast() {
            return Err(RouteError::Unsupported);
        }
        if self.routes.len() >= usize::from(self.limits.routes) {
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
        if self.queues.len() >= usize::from(self.limits.queues) {
            return Err(QueueError::QueueLimit);
        }
        let promised = self.queues.iter().fold(0_u32, |sum, queue| {
            sum.saturating_add(u32::from(queue.config.max_pending.get()))
        });
        let free = u32::from(self.limits.slots).saturating_sub(promised);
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
            closing: false,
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
        } else if let Some(open) = self.queues.iter_mut().find(|open| open.id == queue) {
            open.closing = true;
        }
        Ok(outcome)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.queue(queue).map(|_| ())
    }

    /// No queue is a timed one.
    fn drain_etf(
        &mut self,
        queue: TxQueueId,
        _out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        let error = self.queue(queue).err();
        Err(EtfDrainError::Queue(
            error.unwrap_or(QueueError::EtfRefused),
        ))
    }

    /// The device has no such clock.
    fn tai_now_ns(&mut self) -> Option<u64> {
        None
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
            spent: Spent {
                datagrams: 0,
                bytes: 0,
                ops: 0,
            },
            stop: RxStop::Budget,
        };
        if let Some(failure) = self.0.failure.get() {
            outcome.stop = RxStop::Failed(failure);
            return outcome;
        }
        let place = &self.0.place;
        while outcome.spent.datagrams < budget.datagrams() && outcome.spent.ops < budget.ops() {
            let room = budget.bytes().saturating_sub(outcome.spent.bytes);
            outcome.spent.ops = outcome.spent.ops.saturating_add(1);
            // The device knows the length before it hands a datagram over.
            let mut waiting = lock(&place.inbox.waiting);
            let Some(len) = waiting.front().map(|(_, bytes)| bytes.len()) else {
                outcome.stop = RxStop::WouldBlock;
                break;
            };
            let len = u64::try_from(len).unwrap_or(u64::MAX);
            if len > room {
                break;
            }
            let next = waiting.pop_front();
            // A handler can send to this endpoint.
            drop(waiting);
            let Some((source, bytes)) = next else {
                break;
            };
            outcome.delivered = outcome.delivered.saturating_add(1);
            place.counts.carried(1);
            outcome.spent.datagrams = outcome.spent.datagrams.saturating_add(1);
            outcome.spent.bytes = outcome.spent.bytes.saturating_add(len);
            let epoch = place.snapshot.epoch;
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
        self.0.failure(Side::Rx)
    }

    fn max_datagram(&self) -> u16 {
        self.0.place.snapshot.max_datagram
    }

    fn share_recv(&self) -> Result<Box<dyn SharedRecv>, Errno> {
        Ok(Box::new(Shared(Arc::clone(&self.0.place.inbox))))
    }

    /// A handle only ever says that nothing waits, which stops nothing.
    fn shared_recv_failed(&mut self, errno: Errno) {
        if errno != Errno::AGAIN {
            self.0.fail(errno.raw());
        }
    }
}

/// A receive handle. It keeps the address of its endpoint in use.
#[derive(Debug)]
struct Shared(Arc<Inbox>);

impl SharedRecv for Shared {
    fn recv_batch(&mut self, slab: &mut [u8], stride: usize, results: &mut [RecvResult]) -> usize {
        if stride == 0 {
            return 0;
        }
        let mut written = 0_usize;
        for (buffer, result) in slab.chunks_exact_mut(stride).zip(results) {
            written = written.saturating_add(1);
            let next = lock(&self.0.waiting).pop_front();
            let Some((source, bytes)) = next else {
                *result = RecvResult::Error(Errno::AGAIN);
                break;
            };
            let len = bytes.len().min(stride);
            for (to, from) in buffer.iter_mut().zip(&bytes) {
                *to = *from;
            }
            *result = RecvResult::Datagram {
                len,
                truncated: (bytes.len() >= stride).then_some(bytes.len()),
                source: Some(source),
            };
        }
        written
    }
}
