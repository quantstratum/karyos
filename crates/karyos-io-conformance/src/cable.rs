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
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::{
    Backend, BackendCounter, CapabilitySnapshot, ClockInfo, ContractVersion, EndpointRequest,
    OnInterface, Progress, RxBack, RxHalf, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    Authority, BackendEpoch, BackendFailure, Budget, CancelOutcome, Capability, CapabilityState,
    ClaimError, ClockDomain, ClockEpoch, Commit, CommitError, CommitRejected, CompletionHandler,
    CompletionOutcome, Exposure, FlushOutcome, FlushRequest, FlushStop, GateDecision, Handoff,
    InstanceId, OpenError, PathId, PendingCause, QueueError, Reason, Release, ReturnReason,
    RouteError, RouteId, RxBackend, RxDatagram, RxHandler, RxOutcome, RxStop, SenderGate,
    SenderToken, Spent, SubmissionId, TX_REPORT_CAPACITY, TxBackend, TxEntry, TxEvent, TxFrame,
    TxItemOutcome, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::EtfDrainError;
use karyos_io::sockets::errqueue::ErrEntry;
use karyos_io::sockets::ops::Errno;
use karyos_sys::host_clock::host_monotonic_ns;

use crate::harness::Fault;

/// The longest datagram.
const MAX_DATAGRAM: u16 = 1472;
/// The first port that an end chooses when the request names none.
const FIRST_PORT: u16 = 40_000;
/// Datagrams that wait in one endpoint; more are lost, as on a network.
const INBOX: usize = 4096;
/// Linux and macOS number.
const EIO: i32 = 5;
const EPERM: i32 = 1;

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
    /// An endpoint that did not ask to send to groups takes a route to one.
    TakesAnyGroup,
    /// A request that says in two ways how to send to groups is taken.
    TakesTwoWays,
    /// A request to send to groups is refused, and the error names another part of
    /// it.
    HidesGroupTx,
    /// An endpoint no longer sends to groups after a reset.
    ForgetsGroupTx,
    /// A reopen that cannot send to groups any more names another field.
    HidesGroupTxLater,
    /// An endpoint that sends to groups does not say on which interface.
    HidesInterface,
    /// It says 0, which is no interface.
    NamesNoInterface,
    /// It says so at the open and no longer after a reset.
    LosesInterface,
    /// It names another number than the backend gives for its address.
    NumbersTwice,
    /// An endpoint that is bound to its interface does not name it.
    HidesDevice,
    /// An endpoint that is not bound to its interface names it all the same.
    ClaimsDevice,
    /// An endpoint is no longer bound to its interface after a reset, and says that it
    /// was not asked to.
    ForgetsDevice,
    /// The backend does not have the address of its own endpoint.
    DisownsAddress,
    /// The interface that an endpoint names does not have its address.
    DeniesInterface,
    /// No interface has the address of an open endpoint, though its interface exists.
    LosesAddress,
    /// The interface of an address has none.
    DeniesAddress,
    /// The interface of an address has the number 0.
    CountsFromZero,
    /// The interface to a destination has the number 0.
    RoutesToZero,
    /// A claimed slot that is dropped never comes back.
    SlotLost,
    /// Items that a full report has no room for are lost.
    LostInReport,
    /// The items of one flush leave in the reverse order.
    LastFirst,
    /// A reset and a retirement return the items by their slots.
    BySlot,
    /// A permit above the offer sends all that was offered.
    BrokenGate,
    /// A denied flush sends the items all the same, and reports them as
    /// pending.
    SendsDenied,
    /// A permit below the offer sends all that was offered, and reports only
    /// what was permitted.
    SendsAll,
    /// The gate is asked about the items in the reverse order.
    WrongTokens,
    /// The gate is asked about another authority.
    WrongAuthority,
    /// A flush offers more datagrams than it was asked for.
    IgnoresCount,
    /// The RX half names a datagram limit that is not the one of the
    /// capabilities.
    WrongLimit,
    /// Cancelled items are sent all the same.
    SendsCancelled,
    /// The items that a closed TX half did not send leave after all.
    SendsOnClose,
    /// An item that came back without a link leaves with the next flush after
    /// it.
    LeavesLate,
    /// Datagrams have the first epoch in every epoch.
    OldEpoch,
    /// The halves of two endpoints join.
    JoinsAny,
    /// A join does not look at the TX half.
    JoinsAnyTx,
    /// A retirement does not say what was not sent.
    RetireLoses,
    /// The items that a retirement returns are sent all the same.
    RetireSends,
    /// The items that waited in an endpoint are sent when this part of it is dropped.
    SendsWhenGone(Gone),
    /// After this step of one endpoint, a reset or a retirement, no other one
    /// sends any more.
    StopsOthers(End),
    /// This step of one endpoint throws away what waits for the others.
    EmptiesOthers(End),
    /// A poll of one endpoint throws away what waits for the others.
    ThrowsAway,
    /// After a reset or a retirement of one endpoint the addresses of the others
    /// open again.
    FreesOthers,
    /// An endpoint loses its share of the device with its reset.
    LosesItsShare,
    /// An endpoint opens again without a reset.
    ReopensAtOnce,
    /// A reset or a retirement past its bound never waited for it.
    Impatient,
    /// A seat does not open when the backend is gone: it panics.
    NeedsTheBackend,
    /// The address of an endpoint that was dropped opens again, also while a
    /// half of it is out.
    ForgetsOldHalves,
    /// The RX half alone does not keep the address of an endpoint.
    RxForgetsAddress,
    /// A half that opens after its endpoint was dropped does not keep the
    /// address.
    LateHalfForgets,
    /// The address of an endpoint that is gone waits for a call of another one.
    AddressWaits,
    /// A refused join does not give the address back.
    RefusedJoinKeeps,
    /// The address of an endpoint that was dropped after a reset opens again, also
    /// while a half of it is out.
    LaterEpochForgets,
    /// A seat that is not open yet does not keep the address of a dropped
    /// endpoint once the other half has closed.
    SeatForgets,
    /// No other endpoint sends while a reset waits for its memory.
    StopsWhileHeld,
    /// After the drop of an endpoint whose halves are out no other one sends any
    /// more.
    AbandonStops,
    /// A reopen that finds its address in use takes an epoch all the same.
    ReopenTakesEpoch,
    /// A reopen that finds its address in use says that the endpoint cannot have
    /// it.
    HidesInUse,
    /// An endpoint sends nothing after its own reset while another one is open.
    MuteAfterReset,
    /// An open without a free queue gives another error.
    HidesNoRoom,
    /// The work that waits for the TX half is never done.
    LeavesWork,
    /// A poll takes no notice of its budget of operations.
    PollsOn,
    /// A poll takes no notice of its budget of bytes.
    IgnoresBytes,
    /// A poll says that it spent nothing.
    SpendsNothing,
    /// A poll of the completions releases again what a flush had released.
    ReleasesAgain,
    /// A flush counts all that it offered, also what stayed or came back.
    CountsOffered,
    /// A flush counts one datagram more than it submitted.
    CountsOneMore,
    /// A flush says that it spent one datagram more than it submitted.
    SpendsOneMore,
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
    /// Two counters have the same name.
    SameName,
    /// Two counters change their places once an endpoint was open.
    OtherOrder,
    /// A total is one lower after this.
    TotalFalls(Fall),
    /// A total is one lower in the second read after this, not in the first.
    TotalFallsLater(Fall),
    /// Managed guards are no longer supported once an endpoint was open.
    TakesPromiseBack,
    /// The gate learns wrongly of what was handed over.
    Handoff(Untrue),
    /// A cancel always says that more follows, also with nothing to return.
    EndlessCancel,
    /// A flush that submits all that a queue of one datagram can hold says that it
    /// found no room.
    FullAtOnce,
    /// A timed queue opens like any other.
    OpensTimed,
    /// A send time is taken and forgotten.
    ForgetsSendTime,
    /// A queue that is not timed says that it has no drops to tell.
    NoDropsToTell,
    /// A queue goes on with claims and flushes while its close still returns items.
    ServesWhileClosing,
    /// Releases later, and calls a pool without a free slot exhausted for good.
    NamesNoWay,
    /// Releases later, and once no slot was free none comes back before a reset.
    StaysDry,
    /// Every claim of a slot has the same generation.
    SameGeneration,
    /// Releases later, and the completions of a closed queue make room in the newest
    /// one.
    LateDischarge,
}

/// What is dropped with the items of [`Defect::SendsWhenGone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// A TX half that was not closed.
    Half,
    /// What a TX half gave back, which never joined.
    Back,
    /// A joined endpoint before its reset or its retirement is done.
    Joined,
}

/// What [`Defect::Handoff`] tells the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untrue {
    /// Nothing.
    Unsaid,
    /// Nothing in every epoch after the first.
    UnsaidLater,
    /// Nothing when the gate permits all that it was offered.
    UnsaidInFull,
    /// Nothing of every second flush of a queue, which does not ask the gate and
    /// takes the permit before it for all that it offers.
    Unasked,
    /// Each handoff twice.
    Twice,
    /// Also one of nothing, when the gate permits nothing.
    Denied,
    /// No times.
    Timeless,
    /// Times of the device's own clock.
    OtherClock,
    /// The end before the start.
    Backwards,
    /// All that was offered.
    Offered,
    /// A handoff, although the permitted head stays in its queue.
    Stayed,
    /// A handoff, although the permitted head is lost.
    Lost,
}

/// After what [`Defect::TotalFalls`] and [`Defect::TotalFallsLater`] show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fall {
    /// Halves join.
    Join,
    /// A join is refused.
    RefusedJoin,
    /// A reset is done.
    Reset,
    /// A retirement is done.
    Retirement,
    /// A half is dropped without a close.
    Drop,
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

/// The datagrams whose memory an end of [`Cable::releasing_rarely`] holds.
const HELD: usize = 8;

/// What one endpoint received and did not lend yet.
#[derive(Debug)]
struct Inbox {
    local: SocketAddr,
    waiting: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    /// How far an end like a port knows the peer.
    peer: Mutex<Peer>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Peer {
    #[default]
    Unknown,
    /// A datagram had nowhere to go.
    Wanted,
    Asked,
    Known,
}

/// The endpoints of both ends by address. One is in use as long as its
/// endpoint, a seat or a half still has its inbox.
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
            peer: Mutex::default(),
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

/// The most that one poll adds to the clock of a device, in nanoseconds.
const MAX_STEP: u64 = 10_000_000;

/// What a test runs on the thread of an agent, which it makes fail.
type Trap = Box<dyn FnOnce() + Send>;

/// What the counters of an end show. The agents write them, and a read takes no
/// lock that an agent can hold (ADR-0148 rule 6).
#[derive(Debug, Default)]
struct Counts {
    /// Datagrams that the TX halves sent, and that the RX halves handed over.
    sent: AtomicU64,
    received: AtomicU64,
    /// Endpoints that are open.
    endpoints: AtomicU64,
    /// 1 once a count was not taken because its value was the highest.
    overflowed: AtomicU64,
    /// The next read is the last one before `sent` falls, for a defect.
    falls_next: AtomicBool,
}

impl Counts {
    /// One more in `count`, one of these. At the top it stays there, and
    /// `overflowed` says so.
    fn add(&self, count: &AtomicU64) {
        let more = |now: u64| now.checked_add(1);
        let added = count.try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        if added.is_err() {
            self.overflowed.store(1, Ordering::Relaxed);
        }
    }

    /// One less, and never below zero.
    fn take(count: &AtomicU64) {
        let less = |now: u64| now.checked_sub(1);
        let _ = count.try_update(Ordering::Relaxed, Ordering::Relaxed, less);
    }

    fn endpoints(&self) -> u64 {
        self.endpoints.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Device {
    defect: Option<Defect>,
    /// The clock of the device: the driver clock from one [`Backend::poll`] to
    /// the next, of which each one counts for [`MAX_STEP`] at most.
    now: u64,
    /// The driver clock of the last [`Backend::poll`].
    polled: u64,
    /// No memory comes back.
    held: bool,
    link_down: bool,
    /// The local addresses whose link alone is down.
    cut: Vec<IpAddr>,
    /// Datagrams that the TX halves commit before the link goes down.
    commits: Option<u32>,
    /// Keeps what the TX halves carry, for [`Handle::carried`].
    records: bool,
    carried: Vec<Carried>,
    counts: Arc<Counts>,
    /// Queues that the TX halves opened.
    queues: u64,
    /// The next poll of the completions of a TX half has work to do.
    work: bool,
    open_fails: bool,
    /// No queue is free for one more endpoint.
    full: bool,
    /// The [`Cable`] was dropped.
    gone: bool,
    /// Behaves as [`Cable::like_a_port`] says.
    port: bool,
    /// Behaves as [`Cable::releasing_later`] says.
    later: bool,
    /// Behaves as [`Cable::releasing_rarely`] says.
    rarely: bool,
    /// Behaves as [`Cable::losing_groups`] says.
    losing_groups: bool,
    /// Behaves as [`Cable::often_full`] says.
    often_full: bool,
    /// Behaves as [`Cable::one_by_one`] says.
    one_by_one: bool,
    /// Behaves as [`Cable::narrow`] says.
    narrow: bool,
    /// Behaves as [`Cable::faltering`] says.
    faltering: bool,
    /// Behaves as [`Cable::unsure`] says.
    unsure: bool,
    /// The endpoints that opened, with their inboxes.
    opened: Vec<(InstanceId, Weak<Inbox>)>,
    /// A port has not seen yet that an endpoint which is gone left it nothing.
    unproven: bool,
    /// Addresses that wait for a call of another endpoint, for a defect.
    waiting: Vec<(InstanceId, Arc<Inbox>)>,
    /// Addresses that open again whoever has them, for a defect.
    dropped: Vec<SocketAddr>,
    /// The endpoints that were dropped.
    past: Vec<InstanceId>,
    /// The endpoint of each half that was opened.
    seated: Vec<InstanceId>,
    /// The calls of [`TxBackend::poll_completions`] of each endpoint.
    completions: Vec<(InstanceId, u64)>,
    /// The only endpoint that still sends, for [`Defect::StopsOthers`].
    alone: Option<InstanceId>,
    failing: Option<AgentKind>,
    trap: Option<(AgentKind, Trap)>,
    trapped: bool,
    /// Halves that were opened and not closed; a dropped one still counts.
    halves: usize,
    /// When the oldest reset or retirement that waits began, and which.
    waits: Option<(u64, End)>,
    ended: Option<End>,
    /// Addresses that never come back, for a defect.
    kept: Vec<Arc<Inbox>>,
}

impl Device {
    /// The inboxes of every other endpoint than `instance`.
    fn others(&self, instance: InstanceId) -> Vec<Arc<Inbox>> {
        self.opened
            .iter()
            .filter(|(of, _)| *of != instance)
            .filter_map(|(_, inbox)| inbox.upgrade())
            .collect()
    }

    /// A call of the endpoint `instance` gives back what waited for one.
    fn called(&mut self, instance: InstanceId) {
        self.waiting.retain(|(of, _)| *of == instance);
    }

    /// Forgets a datagram, for a defect.
    fn falls(&mut self, at: Fall) {
        if self.defect == Some(Defect::TotalFalls(at)) {
            Counts::take(&self.counts.sent);
        }
        if self.defect == Some(Defect::TotalFallsLater(at)) {
            self.counts.falls_next.store(true, Ordering::Relaxed);
        }
    }

    /// The TX half of the endpoint `instance` was asked for its completions.
    fn asked(&mut self, instance: InstanceId) {
        match self.completions.iter_mut().find(|(of, _)| *of == instance) {
            Some((_, calls)) => *calls = calls.saturating_add(1),
            None => self.completions.push((instance, 1)),
        }
    }
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Device")
            .field("now", &self.now)
            .field("held", &self.held)
            .field("endpoints", &self.counts.endpoints())
            .field("waits", &self.waits)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

/// A datagram that a TX half sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The address it left from.
    pub from: SocketAddr,
    /// Where it went.
    pub to: SocketAddr,
    /// All of it.
    pub bytes: Vec<u8>,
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
                } else if device.counts.endpoints() == 0 {
                    End::Unused
                } else {
                    End::Used
                };
                let _ = device.ended.get_or_insert(end);
            }
            Fault::OpenFails => device.open_fails = true,
            Fault::NoRoom => device.full = true,
            Fault::WorkWaits => device.work = true,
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

    /// Takes the link of the endpoints at `address` down, or puts it back. The
    /// others keep theirs.
    pub fn cut(&self, address: IpAddr, down: bool) {
        let mut device = lock(&self.0);
        device.cut.retain(|cut| *cut != address);
        if down {
            device.cut.push(address);
        }
    }

    /// Takes the link down once the TX halves have committed `count` more
    /// datagrams, before they flush the last of them.
    pub fn down_after(&self, count: u32) {
        lock(&self.0).commits = Some(count);
    }

    /// Whether the link is down.
    #[must_use]
    pub fn is_down(&self) -> bool {
        lock(&self.0).link_down
    }

    /// What the TX halves sent since the last call. The first one begins the
    /// record.
    #[must_use]
    pub fn carried(&self) -> Vec<Carried> {
        let mut device = lock(&self.0);
        device.records = true;
        std::mem::take(&mut device.carried)
    }

    /// How many queues the TX halves have opened.
    #[must_use]
    pub fn queues(&self) -> u64 {
        lock(&self.0).queues
    }

    /// Runs `trap` once on the thread of `agent`, at the next call of one of
    /// its halves. One that panics makes the agent fail.
    pub fn trap(&self, agent: AgentKind, trap: impl FnOnce() + Send + 'static) {
        lock(&self.0).trap = Some((agent, Box::new(trap)));
    }

    /// Whether no work waits for a TX half ([`Fault::WorkWaits`]).
    #[must_use]
    pub fn work_done(&self) -> bool {
        !lock(&self.0).work
    }

    /// How often each TX half was asked for its completions
    /// ([`TxBackend::poll_completions`]), in the order of the first call. A
    /// half that was never asked is not there, and one that is gone keeps its
    /// count.
    #[must_use]
    pub fn completion_polls(&self) -> Vec<u64> {
        let device = lock(&self.0);
        device.completions.iter().map(|(_, calls)| *calls).collect()
    }

    fn has(&self, defect: Defect) -> bool {
        lock(&self.0).defect == Some(defect)
    }

    /// Tells `gate` of `handoff`, made in `epoch` out of `offered` datagrams,
    /// unless it is one of nothing.
    fn tell<G: SenderGate>(
        &self,
        gate: &mut G,
        mut handoff: Handoff,
        offered: usize,
        epoch: BackendEpoch,
    ) {
        let (untrue, now) = {
            let device = lock(&self.0);
            let untrue = match device.defect {
                Some(Defect::Handoff(untrue)) => Some(untrue),
                _ => None,
            };
            (untrue, device.now)
        };
        if handoff.count == 0 && untrue != Some(Untrue::Denied) {
            return;
        }
        match untrue {
            Some(Untrue::Unsaid) => return,
            Some(Untrue::UnsaidLater) if epoch != BackendEpoch::FIRST => return,
            Some(Untrue::UnsaidInFull) if usize::from(handoff.count) == offered => return,
            Some(Untrue::Twice) => gate.handed_over(handoff),
            Some(Untrue::Timeless) => (handoff.t0, handoff.t1) = (None, None),
            Some(Untrue::OtherClock) => (handoff.t0, handoff.t1) = (Some(now), Some(now)),
            Some(Untrue::Backwards) => {
                // Readings of one clock can be equal.
                handoff.t1 = handoff.t0.map(|t0| t0.saturating_sub(1));
            }
            Some(Untrue::Offered) => handoff.count = u16::try_from(offered).unwrap_or(u16::MAX),
            Some(
                Untrue::UnsaidLater
                | Untrue::UnsaidInFull
                | Untrue::Unasked
                | Untrue::Denied
                | Untrue::Stayed
                | Untrue::Lost,
            )
            | None => {}
        }
        gate.handed_over(handoff);
    }

    fn link_down(&self, local: SocketAddr) -> bool {
        let device = lock(&self.0);
        device.link_down || device.cut.contains(&local.ip())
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
    /// Those of the device, for a read without its lock.
    counts: Arc<Counts>,
    /// How long a reset or a retirement may wait, in nanoseconds.
    bound: u64,
}

impl Cable {
    fn end(wire: &Arc<Wire>, bound: u64) -> Self {
        let device = Device::default();
        Self {
            wire: Arc::clone(wire),
            counts: Arc::clone(&device.counts),
            device: Handle(Arc::new(Mutex::new(device))),
            bound,
        }
    }

    /// The two ends of a new cable, whose devices give their memory back
    /// within `bound` or never. A driver that is late for its next
    /// [`Backend::poll`] uses up 10 ms of the bound at most: the device did not
    /// wait then, its host did.
    #[must_use]
    pub fn pair(bound: Duration) -> (Self, Self) {
        let wire = Arc::new(Wire::default());
        let bound = u64::try_from(bound.as_nanos()).unwrap_or(u64::MAX);
        (Self::end(&wire, bound), Self::end(&wire, bound))
    }

    /// One more end of the same cable, with a device of its own.
    #[must_use]
    pub fn another(&self) -> Self {
        Self::end(&self.wire, self.bound)
    }

    /// An end with `defect`.
    #[must_use]
    pub fn with(self, defect: Defect) -> Self {
        let mut device = lock(&self.device.0);
        device.defect = Some(defect);
        device.later |= matches!(
            defect,
            Defect::NamesNoWay | Defect::StaysDry | Defect::LateDischarge
        );
        drop(device);
        self
    }

    /// This end as another kind of device, one port with a queue that its
    /// endpoints share. All of it is right:
    ///
    /// - It has room for two endpoints.
    /// - Each one asks for its peer first, in [`TxBackend::poll_completions`],
    ///   and gets the answer in its next poll for datagrams. What it sends before
    ///   that is lost.
    /// - Slots come back only in [`TxBackend::poll_completions`], and a claim takes
    ///   the lowest free one.
    /// - A reset and a retirement report the last datagrams that were submitted as
    ///   [`TxItemOutcome::Unknown`].
    /// - An endpoint that is gone leaves its address at once. A new one begins
    ///   without a free slot. It gets the first one in
    ///   [`TxBackend::poll_completions`], and the others there once some endpoint
    ///   has sent.
    /// - A poll gives each datagram that its budget has room for.
    /// - A reopen takes the address of the endpoint or port 0. Any other address is
    ///   refused as [`OpenError::InvalidConfig`], whether it is in use or not.
    #[must_use]
    pub fn like_a_port(self) -> Self {
        lock(&self.device.0).port = true;
        self
    }

    /// This end as a device that holds the memory of a datagram after its flush,
    /// which says [`Release::Deferred`]. A poll of the completions gives the slot
    /// back and says so with [`TxEvent::Released`].
    #[must_use]
    pub fn releasing_later(self) -> Self {
        lock(&self.device.0).later = true;
        self
    }

    /// This end as one that is [`releasing_later`](Self::releasing_later), and
    /// holds the memory of the last few datagrams until more follow. So a reset and
    /// a retirement report each of these as [`TxItemOutcome::Unknown`].
    #[must_use]
    pub fn releasing_rarely(self) -> Self {
        lock(&self.device.0).rarely = true;
        self.releasing_later()
    }

    /// This end as a device that sends to groups in the first epoch of an endpoint
    /// alone: the address has left every interface at the reopen, which says so.
    #[must_use]
    pub fn losing_groups(self) -> Self {
        lock(&self.device.0).losing_groups = true;
        self
    }

    /// This end as a device whose ring is often full. Of the flushes that a gate
    /// permits less than it was offered, the first one of three exposes nothing and
    /// does not tell the gate, and the others expose the head alone, also when the
    /// permit is longer. The rest stays in its queue.
    #[must_use]
    pub fn often_full(self) -> Self {
        lock(&self.device.0).often_full = true;
        self
    }

    /// This end as a device that offers its gate one datagram for each flush.
    #[must_use]
    pub fn one_by_one(self) -> Self {
        lock(&self.device.0).one_by_one = true;
        self
    }

    /// This end as a device on which every endpoint after the first begins with one
    /// free slot, and gets the others once it has sent.
    #[must_use]
    pub fn narrow(self) -> Self {
        lock(&self.device.0).narrow = true;
        self
    }

    /// This end as a device whose ring and link fail for a moment. Of every five
    /// flushes of a queue the first one finds no room, if the gate permits it, and
    /// does not tell the gate. The second one finds no link and returns what it
    /// would offer. Every third claim finds no link either.
    #[must_use]
    pub fn faltering(self) -> Self {
        lock(&self.device.0).faltering = true;
        self
    }

    /// This end as a device that loses the evidence of a datagram. Of a flush that
    /// submits more than one it reports the first as [`TxItemOutcome::Unknown`], behind
    /// all others, although that one leaves too.
    #[must_use]
    pub fn unsure(self) -> Self {
        lock(&self.device.0).unsure = true;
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
        // Each address has an interface of its own.
        let named = number_of(endpoint.inbox.local.ip());
        let defect = lock(&self.device.0).defect;
        let interface = match defect {
            Some(Defect::HidesInterface) => None,
            Some(Defect::NamesNoInterface) => Some(0),
            Some(Defect::LosesInterface) if endpoint.epoch != BackendEpoch::FIRST => None,
            Some(Defect::NumbersTwice) => named.map(|number| number ^ 1),
            _ => named,
        };
        let mut capabilities = snapshot(endpoint, interface);
        match defect {
            Some(Defect::HidesDevice) => capabilities.interface = None,
            Some(Defect::ClaimsDevice) if endpoint.request.device.is_some() => {
                let denied = CapabilityState::Fallback(Reason::Denied { errno: EPERM });
                capabilities.set_state(Capability::DeviceBinding, denied);
            }
            _ => {}
        }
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
                short: endpoint.short,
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
        let progress = self.next_step(endpoint, report, why)?;
        endpoint.stage = match (why, progress) {
            (End::Reset, Progress::Done) => Stage::Reset,
            (End::Reset, _) => Stage::Resetting,
            _ => Stage::Joined,
        };
        Ok(progress)
    }

    fn next_step(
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
            if let Some(leaks) = &mut endpoint.leaks {
                leaks.items.retain(|(ticket, ..)| *ticket != entry.ticket);
            }
        }
        let mut device = lock(&self.device.0);
        let waits =
            device.held || (endpoint.began.is_some() && device.defect == Some(Defect::EndlessWait));
        if device.defect == Some(Defect::StopsWhileHeld) {
            device.alone = waits.then_some(endpoint.instance);
        }
        if !waits {
            device.falls(if why == End::Reset {
                Fall::Reset
            } else {
                Fall::Retirement
            });
            if device.defect == Some(Defect::StopsOthers(why)) {
                device.alone = Some(endpoint.instance);
            }
            for other in device.others(endpoint.instance) {
                if device.defect == Some(Defect::EmptiesOthers(why)) {
                    lock(&other.waiting).clear();
                }
                if device.defect == Some(Defect::FreesOthers) {
                    device.dropped.push(other.local);
                }
            }
            return Ok(Progress::Done);
        }
        let now = device.now;
        let began = *endpoint.began.get_or_insert(now);
        if device.waits.is_none_or(|(oldest, _)| began < oldest) {
            device.waits = Some((began, why));
        }
        if device.ended.is_none()
            && now.saturating_sub(began) < self.bound
            && device.defect != Some(Defect::Impatient)
        {
            return Ok(Progress::NotYet);
        }
        Err(OpenError::BoundExpired)
    }
}

/// The items that a closed TX half did not send and that no report has returned
/// yet, for a defect that sends them.
#[derive(Debug)]
struct Leaks {
    wire: Arc<Wire>,
    source: SocketAddr,
    items: Vec<(TxTicket, SocketAddr, Vec<u8>)>,
    /// What has them now.
    of: Gone,
    device: Handle,
}

impl Leaks {
    fn send(&mut self) {
        for (_, destination, bytes) in self.items.drain(..) {
            self.wire.carry(self.source, destination, bytes);
        }
    }
}

impl Drop for Leaks {
    fn drop(&mut self) {
        if self.device.has(Defect::SendsWhenGone(self.of)) {
            self.send();
        }
    }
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
    request: EndpointRequest,
    instance: InstanceId,
    epoch: BackendEpoch,
    /// What the TX half left, once the halves are joined.
    unsent: Option<VecDeque<TxEntry>>,
    leaks: Option<Leaks>,
    stage: Stage,
    /// When the reset or the retirement began.
    began: Option<u64>,
    /// Begins without a free slot, or with one as [`Cable::narrow`] says.
    short: bool,
    device: Handle,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let mut device = lock(&self.device.0);
        Counts::take(&device.counts.endpoints);
        let later = self.epoch != BackendEpoch::FIRST;
        match device.defect {
            Some(Defect::ForgetsOldHalves) => device.dropped.push(self.inbox.local),
            Some(Defect::LaterEpochForgets) if later => device.dropped.push(self.inbox.local),
            Some(Defect::AbandonStops) if self.unsent.is_none() => {
                device.alone = Some(self.instance);
            }
            Some(Defect::AddressWaits) => {
                let inbox = Arc::clone(&self.inbox);
                device.waiting.push((self.instance, inbox));
            }
            _ => {}
        }
        device.past.push(self.instance);
        device.unproven = device.port;
    }
}

/// The number of the interface that has `address`. None is for the unspecified
/// address, and none for IPv6, which no cable carries.
fn number_of(address: IpAddr) -> Option<u32> {
    match address {
        IpAddr::V4(address) => Some(u32::from(address)).filter(|number| *number != 0),
        IpAddr::V6(_) => None,
    }
}

/// The capabilities of `endpoint`, whose device names `interface` for groups.
fn snapshot(endpoint: &Endpoint, interface: Option<u32>) -> CapabilitySnapshot {
    let mut snapshot = CapabilitySnapshot::new(
        endpoint.instance,
        endpoint.epoch,
        endpoint.inbox.local,
        MAX_DATAGRAM,
        ClockInfo::new(ClockDomain::HostMonotonic, ClockEpoch::new(1), 1),
    );
    snapshot.dont_fragment = CapabilityState::Active;
    if endpoint.request.group_tx.is_some() {
        snapshot.interface = interface;
    }
    if let Some(device) = endpoint.request.device {
        snapshot.interface = Some(device.get());
        snapshot.set_state(Capability::DeviceBinding, CapabilityState::Active);
    }
    snapshot
}

impl Drop for Cable {
    fn drop(&mut self) {
        lock(&self.device.0).gone = true;
    }
}

impl Backend for Cable {
    const CONTRACT: ContractVersion = ContractVersion::new(1, 1);

    type Endpoint = Endpoint;
    type TxSeat = TxSeat;
    type RxSeat = RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Endpoint, Seats<Self>), OpenError> {
        let two = request.group_tx.is_some() && (request.multicast.is_some() || request.etf_route);
        let taken = two && self.has(Defect::TakesTwoWays);
        if request.group_tx.is_some() && self.has(Defect::HidesGroupTx) {
            return Err(OpenError::InvalidConfig {
                field: "local",
                value: 0,
            });
        }
        if (request.multicast.is_some() || request.etf_route) && !taken {
            return Err(OpenError::InvalidConfig {
                field: "multicast or etf_route",
                value: 1,
            });
        }
        let forgotten = {
            let mut device = lock(&self.device.0);
            if device.full {
                return Err(if device.defect == Some(Defect::HidesNoRoom) {
                    OpenError::Os {
                        operation: "open",
                        errno: EIO,
                    }
                } else {
                    OpenError::NoCapacity
                });
            }
            if device.open_fails {
                let _ = device.ended.get_or_insert(End::Open);
                return Err(OpenError::Os {
                    operation: "open",
                    errno: EIO,
                });
            }
            device.opened.retain(|(_, inbox)| inbox.strong_count() > 0);
            if device.port && device.opened.len() >= 2 {
                return Err(OpenError::NoCapacity);
            }
            device.dropped.contains(&request.local)
        };
        let shared = forgotten || request.local.port() != 0 && self.has(Defect::SharedAddress);
        let inbox = self.wire.bind(request.local, shared)?;
        let short = {
            let mut device = lock(&self.device.0);
            device.counts.add(&device.counts.endpoints);
            let later = device.narrow && !device.opened.is_empty();
            device.opened.push((instance, Arc::downgrade(&inbox)));
            device.unproven || later
        };
        let endpoint = Endpoint {
            inbox,
            request: *request,
            instance,
            epoch: BackendEpoch::FIRST,
            unsent: None,
            leaks: None,
            stage: Stage::Joined,
            began: None,
            short,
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
        let refused = rx != mine || tx.of != mine && !self.has(Defect::JoinsAnyTx);
        if refused && !self.has(Defect::JoinsAny) {
            lock(&self.device.0).falls(Fall::RefusedJoin);
            if self.has(Defect::RefusedJoinKeeps) {
                let inbox = Arc::clone(&endpoint.inbox);
                lock(&self.device.0).kept.push(inbox);
            }
            return Err(OpenError::HalvesNotJoined);
        }
        lock(&self.device.0).falls(Fall::Join);
        endpoint.unsent = Some(tx.unsent);
        let mut leaks = tx.leaks;
        leaks.of = Gone::Joined;
        endpoint.leaks = Some(leaks);
        endpoint.stage = Stage::Joined;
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
        let sent = endpoint.unsent.as_ref().is_some_and(VecDeque::is_empty);
        let ready = endpoint.stage == Stage::Reset || self.has(Defect::ReopensAtOnce);
        if !sent || !ready {
            return Err(OpenError::ResetIncomplete);
        }
        if self.has(Defect::LosesItsShare) && lock(&self.device.0).full {
            return Err(OpenError::NoCapacity);
        }
        let hides = self.has(Defect::HidesGroupTxLater);
        if request.group_tx.is_some() && (hides || lock(&self.device.0).losing_groups) {
            return Err(OpenError::InvalidConfig {
                field: if hides { "local" } else { "group_tx.interface" },
                value: 0,
            });
        }
        // The old halves are gone, so only the endpoint uses its address.
        if request.local != endpoint.inbox.local {
            if lock(&self.device.0).port && request.local.port() != 0 {
                return Err(OpenError::InvalidConfig {
                    field: "local",
                    value: u64::from(request.local.port()),
                });
            }
            let bound = self.wire.bind(request.local, false);
            if bound.is_err() && self.has(Defect::HidesInUse) {
                return Err(OpenError::InvalidConfig {
                    field: "local",
                    value: u64::from(request.local.port()),
                });
            }
            if bound.is_err() && self.has(Defect::ReopenTakesEpoch) {
                endpoint.epoch = endpoint.epoch.next()?;
            }
            endpoint.inbox = bound?;
            let place = (endpoint.instance, Arc::downgrade(&endpoint.inbox));
            lock(&self.device.0).opened.push(place);
        }
        lock(&endpoint.inbox.waiting).clear();
        *lock(&endpoint.inbox.peer) = Peer::Unknown;
        endpoint.epoch = endpoint.epoch.next()?;
        endpoint.request = *request;
        if self.has(Defect::ForgetsGroupTx) {
            endpoint.request.group_tx = None;
        }
        if self.has(Defect::ForgetsDevice) {
            endpoint.request.device = None;
        }
        endpoint.unsent = None;
        endpoint.began = None;
        endpoint.short = false;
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
        if self.has(Defect::RetireLoses)
            && let Some(unsent) = &mut endpoint.unsent
        {
            unsent.clear();
        }
        if self.has(Defect::RetireSends) {
            endpoint.leaks.iter_mut().for_each(Leaks::send);
        }
        self.give_back(endpoint, report, End::Retirement)
    }

    /// An endpoint gets only what goes to its own address.
    fn isolates_paths(&self) -> bool {
        true
    }

    /// An end of a cable has every address.
    fn owns_address(&self, _: IpAddr) -> bool {
        !self.has(Defect::DisownsAddress)
    }

    fn interface_index(&self, address: IpAddr) -> Option<u32> {
        if self.has(Defect::CountsFromZero) {
            return Some(0);
        }
        number_of(address)
    }

    fn on_interface(&self, interface: u32, address: IpAddr) -> Option<OnInterface> {
        let number = number_of(address)?;
        Some(if self.has(Defect::LosesAddress) {
            OnInterface::Nowhere
        } else if number == interface && !self.has(Defect::DeniesInterface) {
            OnInterface::Yes
        } else {
            OnInterface::No
        })
    }

    fn has_address(&self, _: u32) -> Option<bool> {
        Some(!self.has(Defect::DeniesAddress))
    }

    /// The interfaces of one address at the two ends are joined.
    fn route_interface(&self, target: IpAddr) -> Option<u32> {
        if self.has(Defect::RoutesToZero) {
            return Some(0);
        }
        number_of(target)
    }

    /// It has no timed route, and refuses a request for one.
    fn etf_supported(&self) -> bool {
        false
    }

    /// The other end has a datagram when the flush returns.
    fn supports_managed_guards(&self) -> bool {
        let device = lock(&self.device.0);
        device.defect != Some(Defect::TakesPromiseBack) || device.opened.is_empty()
    }

    fn poll(&mut self, now: u64) -> bool {
        let mut device = lock(&self.device.0);
        let stands = device.defect == Some(Defect::ClockOfTheHalves)
            && device.halves == 0
            && !device.trapped;
        let step = now.saturating_sub(device.polled).min(MAX_STEP);
        device.polled = now;
        if !stands {
            device.now = device.now.saturating_add(step);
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

    fn backend_counters(&self) -> Vec<BackendCounter> {
        let device = lock(&self.device.0);
        let same = device.defect == Some(Defect::SameName);
        let mut counters = vec![
            BackendCounter::event("datagrams sent"),
            BackendCounter::event(if same {
                "datagrams sent"
            } else {
                "datagrams received"
            }),
            BackendCounter::gauge("endpoints open"),
            BackendCounter::gauge("counts overflowed"),
        ];
        if device.defect == Some(Defect::OtherOrder) && !device.opened.is_empty() {
            counters.swap(0, 1);
        }
        counters
    }

    /// The device counts for its halves, so one that is gone leaves its part.
    fn read_backend_counters(&mut self, values: &mut [u64]) {
        let counts = &self.counts;
        let now = [
            &counts.sent,
            &counts.received,
            &counts.endpoints,
            &counts.overflowed,
        ];
        for (value, now) in values.iter_mut().zip(now) {
            *value = now.load(Ordering::Relaxed);
        }
        if counts.falls_next.swap(false, Ordering::Relaxed) {
            Counts::take(&counts.sent);
        }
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
    closed: Cell<bool>,
}

impl Drop for Common {
    fn drop(&mut self) {
        if !self.closed.get() {
            lock(&self.place.device.0).falls(Fall::Drop);
        }
    }
}

impl Common {
    fn new(place: Place) -> Self {
        Self::check_the_backend(&place);
        {
            let mut device = lock(&place.device.0);
            device.halves = device.halves.saturating_add(1);
            device.seated.push(place.snapshot.instance);
            if device.defect == Some(Defect::LateHalfForgets)
                && device.past.contains(&place.snapshot.instance)
            {
                device.dropped.push(place.inbox.local);
            }
        }
        Self {
            place,
            stays: PhantomData,
            failure: Cell::new(None),
            closed: Cell::new(false),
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
        self.closed.set(true);
        let mut device = lock(&self.place.device.0);
        device.halves = device.halves.saturating_sub(1);
        let instance = self.place.snapshot.instance;
        let seated = device.seated.iter().filter(|of| **of == instance).count();
        if device.defect == Some(Defect::SeatForgets)
            && seated == 1
            && device.past.contains(&instance)
        {
            device.dropped.push(self.place.inbox.local);
        }
    }

    /// Whether a seat still opens here. A panic of [`Defect::NeedsTheBackend`]
    /// says nothing by itself.
    fn check_the_backend(place: &Place) {
        let gone = {
            let device = lock(&place.device.0);
            device.gone && device.defect == Some(Defect::NeedsTheBackend)
        };
        if gone {
            std::panic::resume_unwind(Box::new("the backend is gone"));
        }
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
    /// Begins without a free slot, or with one as [`Cable::narrow`] says.
    short: bool,
}

/// The seat of an [`Rx`].
#[derive(Debug)]
pub struct RxSeat(Place);

/// What a TX half leaves.
#[derive(Debug)]
pub struct Left {
    of: (InstanceId, BackendEpoch),
    unsent: VecDeque<TxEntry>,
    leaks: Leaks,
}

impl Seat for TxSeat {
    type Half = Tx;
    type Back = Left;

    fn open(self) -> Result<Tx, OpenError> {
        let mut free: Vec<_> = (0..u32::from(self.request.tx_slots.get())).rev().collect();
        let missing = if self.short {
            let narrow = lock(&self.place.device.0).narrow;
            free.split_off(usize::from(narrow))
        } else {
            Vec::new()
        };
        Ok(Tx {
            common: Common::new(self.place),
            wire: self.wire,
            request: self.request,
            routes: Vec::new(),
            queues: Vec::new(),
            handles: 0,
            free,
            missing,
            claims: 0,
            asked: 0,
            carried: 0,
            late: Vec::new(),
            used: Vec::new(),
            released: Vec::new(),
            held: Vec::new(),
            partial: 0,
            last: None,
            dry: false,
            orphans: 0,
        })
    }

    fn close(half: Tx) -> Left {
        half.common.close();
        if half.common.place.device.has(Defect::SendsOnClose) {
            for queue in &half.queues {
                half.leak(queue);
            }
        }
        if half.common.place.device.has(Defect::RxForgetsAddress) {
            let local = half.common.place.inbox.local;
            lock(&half.common.place.device.0).dropped.push(local);
        }
        let items = half
            .queues
            .iter()
            .flat_map(|queue| queue.pending.iter().map(|item| (queue.destination, item)))
            .map(|(destination, item)| {
                let ticket = item.entry(TxItemOutcome::Unknown).ticket;
                (ticket, destination, item.bytes.clone())
            })
            .collect();
        let leaks = Leaks {
            wire: Arc::clone(&half.wire),
            source: half.common.place.inbox.local,
            items,
            of: Gone::Back,
            device: half.common.place.device.clone(),
        };
        let reason = ReturnReason::Reset;
        let port = lock(&half.common.place.device.0).port;
        let unproven = half.last.filter(|_| port).map(|entry| TxEntry {
            outcome: TxItemOutcome::Unknown,
            ..entry
        });
        let told = !half.common.place.device.has(Defect::ForgetsUnsent);
        let mut unsent: Vec<_> = half
            .queues
            .iter()
            .filter(|_| told)
            .flat_map(|queue| &queue.pending)
            .map(|item| item.entry(TxItemOutcome::Returned { reason }))
            .chain(unproven)
            .chain(half.held.iter().map(|entry| TxEntry {
                outcome: TxItemOutcome::Unknown,
                ..*entry
            }))
            .collect();
        if half.common.place.device.has(Defect::BySlot) {
            unsent.sort_by_key(|entry| entry.ticket.id().slot());
        }
        Left {
            of: half.common.of(),
            leaks,
            unsent: unsent.into(),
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
    /// A close has begun and has items left to return.
    closing: bool,
    /// Room beyond its own, for [`Defect::LateDischarge`].
    extra: usize,
    /// Its flushes, for an end that falters.
    flushes: u32,
    /// The gate permitted its last flush, for [`Untrue::Unasked`].
    permitted: bool,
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
    /// Slots that a port does not know to be free yet.
    missing: Vec<u32>,
    /// Claims made: the generation of every slot.
    claims: u64,
    /// Claims asked for, for an end that falters.
    asked: u32,
    /// Datagrams sent.
    carried: u64,
    /// What [`Defect::LeavesLate`] sends with the next flush.
    late: Vec<(SocketAddr, Vec<u8>)>,
    /// Slots that wait for a poll of the completions.
    used: Vec<u32>,
    /// The items that the next polls of the completions name as released.
    released: Vec<(SubmissionId, SenderToken)>,
    /// Datagrams whose memory an end that releases rarely still has.
    held: Vec<TxEntry>,
    /// Flushes that a gate permitted less than it was offered.
    partial: u32,
    /// The last datagram that was submitted.
    last: Option<TxEntry>,
    /// A claim found no free slot, for [`Defect::StaysDry`].
    dry: bool,
    /// Items in flight of queues that are closed, for [`Defect::LateDischarge`].
    orphans: usize,
}

impl Drop for Tx {
    fn drop(&mut self) {
        let dropped = !self.common.closed.get();
        if dropped
            && self
                .common
                .place
                .device
                .has(Defect::SendsWhenGone(Gone::Half))
        {
            for queue in &self.queues {
                self.leak(queue);
            }
        }
    }
}

impl Tx {
    /// The queue `id`, unless it is closed or closing.
    fn queue(&mut self, id: TxQueueId) -> Result<&mut Queue, QueueError> {
        self.queues
            .iter_mut()
            .find(|queue| queue.id == id && !queue.closing)
            .ok_or(QueueError::UnknownQueue)
    }

    /// Sends what `queue` should not send, for a defect.
    fn leak(&self, queue: &Queue) {
        let source = self.common.place.inbox.local;
        for item in &queue.pending {
            self.wire
                .carry(source, queue.destination, item.bytes.clone());
        }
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
            _ if !commit.options.is_none()
                && !self.tx.common.place.device.has(Defect::ForgetsSendTime) =>
            {
                Some(CommitError::UnsupportedOption)
            }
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
        let mut device = lock(&self.tx.common.place.device.0);
        if let Some(left) = device.commits {
            let left = left.saturating_sub(1);
            device.link_down |= left == 0;
            device.commits = (left > 0).then_some(left);
        }
        drop(device);
        Ok(ticket)
    }
}

impl TxBackend for Tx {
    type Frame<'a> = Frame<'a>;

    fn claim_tx(&mut self, queue: TxQueueId, len: usize) -> Result<Frame<'_>, ClaimError> {
        if self
            .common
            .place
            .device
            .link_down(self.common.place.inbox.local)
        {
            return Err(ClaimError::NotActive);
        }
        self.asked = self.asked.wrapping_add(1);
        if lock(&self.common.place.device.0).faltering && self.asked.is_multiple_of(3) {
            return Err(ClaimError::NotActive);
        }
        let open = self.queue(queue).map_err(|_| ClaimError::UnknownQueue)?;
        let most = open.config.max_pending.get();
        let waiting = open.pending.len().saturating_sub(open.extra);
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
        if lock(&self.common.place.device.0).port {
            // The lowest one last.
            self.free.sort_unstable_by(|one, other| other.cmp(one));
        }
        let dry = self.dry && self.common.place.device.has(Defect::StaysDry);
        let Some(slot) = self.free.pop().filter(|_| !dry) else {
            self.dry = true;
            return Err(if self.common.place.device.has(Defect::NamesNoWay) {
                ClaimError::IdentityExhausted
            } else {
                ClaimError::PoolExhausted
            });
        };
        self.claims = generation.get();
        let generation = if self.common.place.device.has(Defect::SameGeneration) {
            NonZeroU64::MIN
        } else {
            generation
        };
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
        let mut open = self.queues.iter_mut();
        let found = open.find(|open| open.id == request.queue && !open.closing);
        let Some(queue) = found else {
            outcome.stop = FlushStop::Queue(QueueError::UnknownQueue);
            return outcome;
        };
        if let Some(failure) = self.common.failure.get() {
            outcome.stop = FlushStop::Failed(failure);
            return outcome;
        }
        let device = &self.common.place.device;
        let (one_by_one, faltering) = {
            let device = lock(&device.0);
            (device.one_by_one, device.faltering)
        };
        queue.flushes = queue.flushes.wrapping_add(1);
        // Which of its five flushes this is.
        let turn = if faltering { queue.flushes % 5 } else { 0 };
        let most = if one_by_one {
            1
        } else if device.has(Defect::IgnoresCount) {
            TX_REPORT_CAPACITY
        } else {
            TX_REPORT_CAPACITY.min(usize::from(request.max_datagrams.get()))
        };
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
        let asks = device.has(Defect::AsksWithoutLink) && offered > 0;
        if (device.link_down(source) || turn == 2) && !asks {
            let reason = ReturnReason::LinkDown;
            for item in queue.pending.drain(..offered) {
                let entry = item.entry(TxItemOutcome::Returned { reason });
                let _ = writer.push(entry);
                if device.has(Defect::CountsOffered) {
                    outcome.submitted = outcome.submitted.saturating_add(1);
                }
                self.free.push(entry.ticket.id().slot());
                if device.has(Defect::LeavesLate) {
                    self.late.push((queue.destination, item.bytes));
                }
            }
            outcome.stop = FlushStop::Queue(QueueError::NotActive);
            return outcome;
        }
        for (destination, bytes) in self.late.drain(..) {
            self.wire.carry(source, destination, bytes);
        }
        if offered == 0 {
            outcome.stop = queue.pending.front().map_or(FlushStop::QueueEmpty, |item| {
                FlushStop::HeadExceedsBudget {
                    head_len: item.len(),
                }
            });
            return outcome;
        }
        if device.has(Defect::WrongTokens) {
            tokens.reverse();
            lengths.reverse();
        }
        let unasked = device.has(Defect::Handoff(Untrue::Unasked)) && queue.permitted;
        let all = u16::try_from(offered).ok().and_then(NonZeroU16::new);
        let decision = match all {
            Some(count) if unasked => GateDecision::Permit { count },
            _ => gate.check(&Exposure {
                authority: if device.has(Defect::WrongAuthority) {
                    Authority::FIRST
                } else {
                    queue.config.authority
                },
                route: queue.config.route,
                epoch,
                tokens: &tokens,
                lengths: &lengths,
            }),
        };
        queue.permitted = !unasked && matches!(decision, GateDecision::Permit { .. });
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
        let (port, later) = {
            let device = lock(&device.0);
            (device.port, device.later)
        };
        let release = if later {
            Release::Deferred
        } else {
            Release::AtSubmission
        };
        let names = later || device.has(Defect::ReleasesAgain);
        // What the device takes of the permitted head.
        let mut taken = permitted;
        let mut tells = !unasked;
        if permitted > 0 && turn == 1 {
            (taken, tells) = (0, false);
        }
        if permitted > 0 && permitted < offered {
            let often_full = lock(&device.0).often_full;
            self.partial = self.partial.wrapping_add(1);
            if often_full {
                if self.partial % 3 == 1 {
                    (taken, tells) = (0, false);
                } else {
                    taken = 1;
                }
            }
            if device.has(Defect::Handoff(Untrue::Stayed)) {
                taken = 0;
            }
        }
        if taken < permitted {
            outcome.stop = FlushStop::WouldBlock;
        }
        let rarely = lock(&device.0).rarely;
        let mut leaving = Vec::with_capacity(taken);
        let mut unknown = None;
        let unsure = taken > 1 && lock(&device.0).unsure;
        for item in queue.pending.drain(..taken) {
            if unsure && unknown.is_none() {
                // Its slot does not come back before a reset.
                unknown = Some(item.entry(TxItemOutcome::Unknown));
                leaving.push(item.bytes);
                continue;
            }
            let entry = item.entry(TxItemOutcome::Submitted { release });
            let _ = writer.push(entry);
            if names {
                self.released.push((entry.ticket.id(), entry.token));
            }
            if rarely {
                self.held.push(entry);
            }
            outcome.submitted = outcome.submitted.saturating_add(1);
            outcome.bytes = outcome.bytes.saturating_add(u32::from(entry.len));
            if port || later {
                self.used.push(entry.ticket.id().slot());
            } else {
                self.free.push(entry.ticket.id().slot());
            }
            self.last = Some(entry);
            self.carried = self.carried.saturating_add(1);
            if !tires || self.carried <= 1_000 {
                leaving.push(item.bytes);
            }
        }
        let leaks = if permitted == 0 {
            Defect::SendsDenied
        } else {
            Defect::SendsAll
        };
        if device.has(leaks) {
            let rest = offered.saturating_sub(permitted);
            leaving.extend(
                queue
                    .pending
                    .iter()
                    .take(rest)
                    .map(|item| item.bytes.clone()),
            );
        }
        if permitted < offered && device.has(Defect::Handoff(Untrue::Lost)) {
            leaving.clear();
        }
        if device.has(Defect::LastFirst) {
            leaving.reverse();
        }
        if port && !leaving.is_empty() {
            let mut peer = lock(&self.common.place.inbox.peer);
            if *peer != Peer::Known {
                leaving.clear();
            }
            if *peer == Peer::Unknown {
                *peer = Peer::Wanted;
            }
        }
        {
            let mut device = lock(&device.0);
            let others = device.counts.endpoints() > 1;
            let mute = device.defect == Some(Defect::MuteAfterReset)
                && epoch != BackendEpoch::FIRST
                && others;
            let instance = self.common.place.snapshot.instance;
            if mute || device.alone.is_some_and(|alone| alone != instance) {
                leaving.clear();
            }
            if outcome.submitted > 0 {
                device.unproven = false;
            }
        }
        let began = host_monotonic_ns();
        for bytes in leaving {
            let mut recorder = lock(&device.0);
            if recorder.records {
                recorder.carried.push(Carried {
                    from: source,
                    to: queue.destination,
                    bytes: bytes.clone(),
                });
            }
            recorder.counts.add(&recorder.counts.sent);
            drop(recorder);
            self.wire.carry(source, queue.destination, bytes);
        }
        let handoff = Handoff {
            t0: Some(began),
            t1: Some(host_monotonic_ns()),
            count: u16::try_from(permitted).unwrap_or(u16::MAX),
        };
        if tells {
            device.tell(gate, handoff, offered, epoch);
        }
        let left = queue.pending.iter().take(offered.saturating_sub(taken));
        for (at, item) in (taken..).zip(left) {
            let cause = if at >= permitted {
                PendingCause::GateDenied
            } else if at == taken {
                PendingCause::WouldBlock
            } else {
                PendingCause::NotAttempted
            };
            let _ = writer.push(item.entry(TxItemOutcome::Pending { cause }));
        }
        if let Some(entry) = unknown {
            let _ = writer.push(entry);
        }
        if device.has(Defect::FullAtOnce) && taken > 0 && queue.config.max_pending.get() == 1 {
            outcome.stop = FlushStop::WouldBlock;
        }
        outcome.spent = Spent {
            datagrams: u32::from(outcome.submitted),
            bytes: u64::from(outcome.bytes),
            ops: 1,
        };
        if device.has(Defect::CountsOffered) {
            outcome.submitted = u16::try_from(offered).unwrap_or(u16::MAX);
        }
        if device.has(Defect::CountsOneMore) {
            outcome.submitted = outcome.submitted.saturating_add(1);
        }
        if device.has(Defect::SpendsOneMore) {
            outcome.spent.datagrams = outcome.spent.datagrams.saturating_add(1);
        }
        outcome
    }

    fn poll_completions<H: CompletionHandler>(
        &mut self,
        budget: Budget,
        handler: &mut H,
    ) -> CompletionOutcome {
        let mut outcome = CompletionOutcome::default();
        let mut most = usize::try_from(budget.datagrams()).unwrap_or(usize::MAX);
        if lock(&self.common.place.device.0).rarely {
            most = most.min(self.held.len().saturating_sub(HELD));
            let _ = self.held.drain(..most);
        }
        for (id, token) in self.released.drain(..most.min(self.released.len())) {
            handler.event(TxEvent::Released { id, token });
            outcome.events = outcome.events.saturating_add(1);
        }
        let mut device = lock(&self.common.place.device.0);
        device.asked(self.common.place.snapshot.instance);
        // Each slot that comes back is a datagram of which the driver hears.
        let back = most.min(self.used.len());
        outcome.spent.datagrams = u32::try_from(back).unwrap_or(u32::MAX);
        self.free.extend(self.used.drain(..back));
        let late = back.min(self.orphans);
        self.orphans = self.orphans.saturating_sub(late);
        if let Some(newest) = self.queues.last_mut() {
            newest.extra = newest.extra.saturating_add(late);
        }
        if device.narrow && self.carried == 0 {
            // It has the one slot that it began with.
        } else if !device.unproven {
            self.free.append(&mut self.missing);
        } else if self.free.is_empty() {
            self.free.extend(self.missing.pop());
        }
        device.called(self.common.place.snapshot.instance);
        let mut peer = lock(&self.common.place.inbox.peer);
        if *peer == Peer::Wanted {
            *peer = Peer::Asked;
        }
        drop(peer);
        if device.work && device.defect != Some(Defect::LeavesWork) {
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
        if self.common.place.device.has(Defect::SendsCancelled)
            && let Some(open) = self.queues.iter().find(|open| open.id == queue)
        {
            self.leak(open);
        }
        if report.is_empty() {
            let _ = self.queue(queue)?;
        }
        let mut outcome = self.give_back(queue, report, ReturnReason::Cancelled)?;
        outcome.more |= self.common.place.device.has(Defect::EndlessCancel);
        Ok(outcome)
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
        // Nobody else is on its interface: a datagram for a group
        // reaches no one, with any TTL and loopback.
        let group = destination.ip().is_multicast()
            && self.request.group_tx.is_none()
            && !self.common.place.device.has(Defect::TakesAnyGroup);
        if destination.port() == 0 || group {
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
        if config.etf.is_some() && !self.common.place.device.has(Defect::OpensTimed) {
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
        {
            let mut device = lock(&self.common.place.device.0);
            device.queues = device.queues.saturating_add(1);
        }
        let id = TxQueueId::new(self.common.place.snapshot.epoch, 0, generation);
        self.queues.push(Queue {
            id,
            config,
            destination,
            pending: VecDeque::new(),
            closing: false,
            extra: 0,
            flushes: 0,
            permitted: false,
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
            if self.common.place.device.has(Defect::LateDischarge) {
                self.orphans = self.used.len();
            }
        } else if !self.common.place.device.has(Defect::ServesWhileClosing)
            && let Some(open) = self.queues.iter_mut().find(|open| open.id == queue)
        {
            open.closing = true;
        }
        Ok(outcome)
    }

    fn retry_queue(&mut self, queue: TxQueueId) -> Result<(), QueueError> {
        self.queue(queue).map(|_| ())
    }

    fn drain_etf(
        &mut self,
        _queue: TxQueueId,
        _out: &mut [ErrEntry],
    ) -> Result<usize, EtfDrainError> {
        if self.common.place.device.has(Defect::NoDropsToTell) {
            return Ok(0);
        }
        Err(EtfDrainError::Queue(QueueError::EtfRefused))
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
        let inbox = &self.0.place.inbox;
        let device = &self.0.place.device;
        lock(&device.0).called(self.0.place.snapshot.instance);
        let mut peer = lock(&inbox.peer);
        if *peer == Peer::Asked {
            *peer = Peer::Known;
        }
        drop(peer);
        if device.has(Defect::ThrowsAway) {
            for other in lock(&device.0).others(self.0.place.snapshot.instance) {
                lock(&other.waiting).clear();
            }
        }
        // A receive happens only with room for the longest datagram, so the
        // payload never exceeds the budget. A port knows the lengths.
        let on = device.has(Defect::PollsOn);
        let any = device.has(Defect::IgnoresBytes);
        let port = lock(&device.0).port;
        while outcome.spent.datagrams < budget.datagrams()
            && (on || outcome.spent.ops < budget.ops())
        {
            let room = budget.bytes().saturating_sub(outcome.spent.bytes);
            if !any && !port && room < u64::from(MAX_DATAGRAM) {
                break;
            }
            outcome.spent.ops = outcome.spent.ops.saturating_add(1);
            let mut waiting = lock(&inbox.waiting);
            let longer = |bytes: &Vec<u8>| u64::try_from(bytes.len()).is_ok_and(|len| len > room);
            if port && waiting.front().is_some_and(|(_, bytes)| longer(bytes)) {
                break;
            }
            let next = waiting.pop_front();
            drop(waiting);
            let Some((source, bytes)) = next else {
                outcome.stop = RxStop::WouldBlock;
                break;
            };
            outcome.delivered = outcome.delivered.saturating_add(1);
            {
                let device = lock(&device.0);
                device.counts.add(&device.counts.received);
            }
            outcome.spent.datagrams = outcome.spent.datagrams.saturating_add(1);
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            outcome.spent.bytes = outcome.spent.bytes.saturating_add(len);
            let epoch = if self.0.place.device.has(Defect::OldEpoch) {
                BackendEpoch::FIRST
            } else {
                self.0.place.snapshot.epoch
            };
            let lent = RxDatagram::new(&bytes, source, PathId::new(0), epoch, None);
            if handler.datagram(lent).is_break() {
                outcome.stop = RxStop::HandlerStopped;
                break;
            }
        }
        if device.has(Defect::SpendsNothing) {
            outcome.spent = Spent::default();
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
        if self.0.place.device.has(Defect::WrongLimit) {
            return MAX_DATAGRAM - 1;
        }
        MAX_DATAGRAM
    }

    /// Never called: the half does not share.
    fn shared_recv_failed(&mut self, _errno: Errno) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-0148 rule 6: an agent can hold the lock of the device for as long as it
    /// likes.
    #[test]
    fn a_read_of_the_counters_does_not_wait_for_an_agent() {
        let (mut end, _other) = Cable::pair(Duration::from_secs(1));
        let device = end.device.clone();
        let held = lock(&device.0);
        held.counts.add(&held.counts.sent);
        let (done, read) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut values = [9; 4];
            end.read_backend_counters(&mut values);
            let _ = done.send(values);
        });
        let values = read.recv_timeout(Duration::from_secs(30));
        drop(held);
        reader.join().unwrap();
        assert_eq!(values, Ok([1, 0, 0, 0]));
    }

    /// A total never falls, so it does not wrap either.
    #[test]
    fn a_total_at_the_top_stays_there_and_a_gauge_says_so() {
        let (mut end, _other) = Cable::pair(Duration::from_secs(1));
        end.counts.sent.store(u64::MAX - 1, Ordering::Relaxed);
        for overflowed in [0, 1, 1] {
            end.counts.add(&end.counts.sent);
            let mut values = [9; 4];
            end.read_backend_counters(&mut values);
            assert_eq!(values, [u64::MAX, 0, 0, overflowed]);
        }
    }
}
