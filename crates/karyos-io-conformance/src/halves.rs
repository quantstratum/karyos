// SPDX-License-Identifier: Apache-2.0

//! The halves of an endpoint, and its life, without a driver.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::{
    Backend, CapabilitySnapshot, ContractVersion, EndpointRequest, GroupTx, InterfaceSel,
    OnInterface, Progress, RxBack, RxHalf, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    Authority, BackendEpoch, Budget, CancelOutcome, Capability, CapabilityState, ClaimError,
    Commit, CommitError, CompletionHandler, EtfQueue, Exposure, FlushOutcome, FlushRequest,
    FlushStop, GateDecision, InstanceId, OpenError, PendingCause, QueueError, Release,
    ReturnReason, RouteError, RouteId, RxBackend, RxDatagram, RxDrop, RxHandler, SenderGate,
    SenderToken, Spent, SubmissionId, TX_REPORT_CAPACITY, TxBackend, TxEntry, TxEvent, TxFrame,
    TxItemOutcome, TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};
use karyos_io::sockets::endpoint::{EtfDrainError, MulticastConfig};
use karyos_io::sockets::errqueue::ErrEntry;

use crate::harness::{Fault, Harness, Need};
use crate::rig::{beside, cause};
use crate::step::step;
use crate::suite::{Body, Case};

mod counters;
mod managed;

type Done = Result<(), String>;

/// Datagrams a queue of the suite holds.
const PENDING: u16 = 100;
/// The bytes of the last datagram of [`only`]. No other one is as long.
const LAST: &[u8] = b"the last datagram: nothing comes after it";

pub(crate) fn cases<H: Harness>() -> Vec<Case<H>> {
    const DOWN: Need = Need::Fault(Fault::LinkDown);
    const UP: Need = Need::Fault(Fault::LinkUp);
    let case = |name: &str, needs: &[Need], run| Case {
        name: name.to_owned(),
        needs: needs.to_vec(),
        run: Body::Halves(run),
    };
    const HELD: Need = Need::Fault(Fault::MemoryHeld);
    const BACK: Need = Need::Fault(Fault::MemoryBack);
    const TWO: Need = Need::TwoEndpoints;
    const PEER: Need = Need::Peer;
    let mut cases = vec![
        case("halves_have_the_identity_and_the_address", &[], identity),
        case("halves_refuse_an_address_in_use", &[TWO], in_use),
        case("halves_refuse_bad_claims_and_commits", &[], claims),
        case(
            "halves_refuse_a_send_time_without_the_timed_route",
            &[],
            untimed,
        ),
        case("halves_return_what_they_did_not_send", &[], returns),
        case("halves_refuse_a_group_without_its_settings", &[], no_group),
        case("halves_refuse_two_ways_to_send_to_groups", &[], two_ways),
        case("halves_send_to_groups_or_say_so", &[PEER], groups),
        case("halves_carry_in_order", &[PEER], carry),
        case("halves_expose_what_the_gate_permits", &[PEER], permits),
        case("halves_stay_within_their_budgets", &[PEER], budgets),
        case("halves_release_what_they_sent_once", &[PEER], releases),
        case(
            "halves_get_slots_back_without_a_reset",
            &[PEER],
            slots_come_back,
        ),
        case(
            "halves_keep_a_new_queue_from_late_completions",
            &[PEER],
            late_completions,
        ),
        case("halves_do_not_send_what_came_back", &[PEER], came_back),
        case("halves_open_again_after_a_reset", &[PEER], reopens),
        case(
            "halves_return_in_the_order_of_the_commits",
            &[PEER],
            in_order,
        ),
        case("halves_wait_for_their_memory", &[HELD, BACK], memory),
        case(
            "halves_go_on_while_another_endpoint_waits",
            &[PEER, TWO, HELD, BACK],
            others_go_on_meanwhile,
        ),
        case(
            "halves_open_again_after_an_address_in_use",
            &[TWO],
            reopen_in_use,
        ),
        case(
            "halves_open_again_without_room_for_another",
            &[Need::Fault(Fault::NoRoom)],
            keeps_its_share,
        ),
        case("halves_return_what_a_retirement_finds", &[], retires),
        case(
            "halves_do_not_send_what_a_retirement_returned",
            &[PEER, TWO],
            retired_for_good,
        ),
        case(
            "halves_send_nothing_once_their_endpoint_is_gone",
            &[PEER, TWO],
            gone_for_good,
        ),
        case(
            "halves_go_on_while_another_endpoint_ends",
            &[PEER, TWO],
            others_go_on,
        ),
        case("halves_join_only_their_own_endpoint", &[TWO], joins),
        case("halves_outlive_their_endpoint", &[TWO], outlives),
        case("seats_outlive_the_backend", &[], seats_outlive),
        case("halves_wait_for_the_link", &[PEER, DOWN, UP], link),
    ];
    if answers_for_addresses::<H::Backend>() {
        let name = "halves_are_at_an_address_of_the_backend";
        cases.push(case(name, &[], addresses));
        let name = "halves_bind_to_their_interface_or_say_so";
        cases.push(case(name, &[PEER], device));
    }
    cases.extend(counters::cases());
    cases.extend(managed::cases());
    cases
}

/// An error that says what was expected, unless the two are equal.
fn same<T: PartialEq + std::fmt::Debug>(what: &str, found: &T, wanted: &T) -> Done {
    if found == wanted {
        Ok(())
    } else {
        Err(format!("{what}: {found:?}, not {wanted:?}"))
    }
}

fn holds(what: &str, holds: bool) -> Done {
    if holds { Ok(()) } else { Err(what.to_owned()) }
}

type TxOf<B> = <<B as Backend>::TxSeat as Seat>::Half;
type RxOf<B> = <<B as Backend>::RxSeat as Seat>::Half;

/// A backend with one endpoint, whose halves are open on this thread.
struct Side<B: Backend> {
    // Dropped in this order, as a driver does it.
    tx: TxOf<B>,
    rx: RxOf<B>,
    endpoint: B::Endpoint,
    backend: B,
    local: SocketAddr,
    began: Instant,
    limit: Duration,
    /// What arrived and no case has looked at.
    came: Seen,
    /// What a last datagram or a greeting submitted: a reset can report it as
    /// [`TxItemOutcome::Unknown`].
    sent: Vec<TxTicket>,
}

impl<B: Backend> Side<B> {
    fn new(mut backend: B, address: IpAddr, limit: Duration) -> Result<Self, String> {
        let request = EndpointRequest::new(SocketAddr::new(address, 0));
        let opened = Opened::new(&mut backend, &request, 1)?;
        Self::with(backend, opened, limit)
    }

    /// The side of the first endpoint of `backend`.
    fn with(backend: B, opened: Opened<B>, limit: Duration) -> Result<Self, String> {
        let Opened {
            endpoint,
            tx,
            rx,
            local,
        } = opened;
        let mut side = Self {
            tx,
            rx,
            endpoint,
            backend,
            local,
            began: Instant::now(),
            limit,
            came: Seen::default(),
            sent: Vec::new(),
        };
        side.poll()?;
        Ok(side)
    }

    /// What the conductor and the sender do in each cycle. A backend can send
    /// frames of its own only there, and get its slots back only there.
    fn poll(&mut self) -> Done {
        let _ = self.tx.poll_completions(PLENTY, &mut Unheard);
        poll(&mut self.backend, self.began)
    }

    /// [`Self::poll`], and what the receiver does: a backend can need what
    /// arrives here before it sends.
    fn drive(&mut self) -> Done {
        let _ = self.rx.poll_rx(PLENTY, &mut self.came);
        self.poll()
    }

    /// Nothing arrived that no case asked for.
    fn is_quiet(&self) -> Done {
        same("what arrived beside", &self.came.0, &Vec::new())
    }
}

/// The suite asks a half for its completions as the driver does, and learns
/// from the peer what was sent.
struct Unheard;

impl CompletionHandler for Unheard {
    fn event(&mut self, _event: TxEvent) {}
}

/// An endpoint with both halves open.
struct Opened<B: Backend> {
    tx: TxOf<B>,
    rx: RxOf<B>,
    endpoint: B::Endpoint,
    local: SocketAddr,
}

/// What the halves of an endpoint gave back.
type Backs<B> = (TxBack<B>, RxBack<B>);

impl<B: Backend> Opened<B> {
    /// The endpoint number `instance` of `backend`.
    fn new(backend: &mut B, request: &EndpointRequest, instance: u32) -> Result<Self, String> {
        let opened = backend.open(request, identity_of(instance));
        Self::of(opened.map_err(|error| format!("no endpoint: {error}"))?)
    }

    fn of((endpoint, seats): (B::Endpoint, Seats<B>)) -> Result<Self, String> {
        let local = seats.capabilities.local;
        let (tx, rx) = halves::<B>(seats)?;
        Ok(Self {
            tx,
            rx,
            endpoint,
            local,
        })
    }

    /// What the agents do in a cycle, with whatever arrives.
    fn drive(&mut self, seen: &mut Seen) {
        let _ = self.tx.poll_completions(PLENTY, &mut Unheard);
        let _ = self.rx.poll_rx(PLENTY, seen);
    }

    fn close(self) -> (B::Endpoint, Backs<B>) {
        let backs = (B::TxSeat::close(self.tx), B::RxSeat::close(self.rx));
        (self.endpoint, backs)
    }
}

fn identity_of(instance: u32) -> InstanceId {
    NonZeroU32::new(instance).map_or(InstanceId::FIRST, InstanceId::new)
}

/// The backend under test and the peer.
type Both<H> = (Side<<H as Harness>::Backend>, Side<<H as Harness>::Peer>);

fn poll<B: Backend>(backend: &mut B, began: Instant) -> Done {
    let now = u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX);
    holds("the backend has nothing left to serve", backend.poll(now))
}

fn halves<B: Backend>(seats: Seats<B>) -> Result<(TxOf<B>, RxOf<B>), String> {
    let failed = |error| format!("a half does not open: {error}");
    Ok((
        seats.tx.open().map_err(failed)?,
        seats.rx.open().map_err(failed)?,
    ))
}

fn here<H: Harness>(harness: &mut H) -> Result<Side<H::Backend>, String> {
    let backend = harness.backend()?;
    Side::new(backend, harness.address(), harness.limit())
}

/// Both sides, once a datagram of each reaches the other: a backend can
/// return the first ones while it asks for the address of its peer.
fn both<H: Harness>(harness: &mut H) -> Result<Both<H>, String> {
    let here = here(harness)?;
    beside_a_peer(harness, here)
}

/// [`both`], with `here` open already.
fn beside_a_peer<H: Harness>(
    harness: &mut H,
    mut here: Side<H::Backend>,
) -> Result<Both<H>, String> {
    let peer = harness.peer()?;
    let mut there = Side::new(peer, harness.peer_address(), harness.limit())?;
    greet(&mut here, &mut there).map_err(|error| format!("to the peer: {error}"))?;
    greet(&mut there, &mut here).map_err(|error| format!("from the peer: {error}"))?;
    Ok((here, there))
}

/// Sends greetings until one arrived, and then a last one: nothing else
/// arrives, and nothing is left on the way.
fn greet<S: Backend, R: Backend>(from: &mut Side<S>, to: &mut Side<R>) -> Done {
    let (route, queue) = open_queue(&mut from.tx, to.local)?;
    let mut report = TxReport::new();
    step("the first datagram arrives");
    let began = Instant::now();
    while to.came.0.is_empty() {
        if began.elapsed() >= from.limit {
            return Err(format!("no datagram arrives within {:?}", from.limit));
        }
        let _ = send_soon(from, to, queue, 0, GREETING)?;
        let _ = flush(&mut from.tx, queue, 1, &mut report);
        from.sent.extend(submitted(&mut report));
        let _ = from.tx.cancel_pending(queue, &mut report);
        report = TxReport::new();
        from.drive()?;
        std::thread::sleep(Duration::from_millis(1));
        to.drive()?;
    }
    close_queue(&mut from.tx, route, queue)?;
    let seen = before_the_last(from, to)?;
    let epoch = to.rx.capabilities().epoch;
    match seen.iter().find(|came| {
        (came.bytes.as_slice(), came.source, came.epoch) != (GREETING, from.local, epoch)
    }) {
        Some(came) => Err(format!("something else than a greeting arrived: {came:?}")),
        None => Ok(()),
    }
}

/// The tickets of what a flush submitted.
fn submitted(report: &mut TxReport) -> Vec<TxTicket> {
    submitted_of(&drain(report)).collect()
}

fn submitted_of(entries: &[TxEntry]) -> impl Iterator<Item = TxTicket> {
    entries
        .iter()
        .filter(|entry| matches!(entry.outcome, TxItemOutcome::Submitted { .. }))
        .map(|entry| entry.ticket)
}

const GREETING: &[u8] = b"greeting";

/// Tries `attempt` until it gives something, for `from`'s limit at most, and drives
/// both sides between two attempts. A step of its own for the watchdog.
fn until<S: Backend, R: Backend, T>(
    from: &mut Side<S>,
    to: &mut Side<R>,
    what: &str,
    mut attempt: impl FnMut(&mut Side<S>) -> Result<Option<T>, String>,
) -> Result<T, String> {
    step(what);
    let began = Instant::now();
    loop {
        if let Some(done) = attempt(from)? {
            return Ok(done);
        }
        if began.elapsed() >= from.limit {
            return Err(format!("{what}: not within {:?}", from.limit));
        }
        from.drive()?;
        to.drive()?;
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// [`send`], or nothing while a later claim can succeed: no slot is free until a
/// receiver has taken what an older endpoint sent, or the backend waits for its
/// link.
fn try_send(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    token: u64,
    bytes: &[u8],
) -> Result<Option<TxTicket>, String> {
    match tx.claim_tx(queue, bytes.len()) {
        Ok(frame) => fill(frame, token, bytes).map(Some),
        Err(ClaimError::PoolExhausted | ClaimError::NotActive) => Ok(None),
        Err(error) => Err(format!("the claim for item {token} is refused: {error}")),
    }
}

/// [`send`], once a claim succeeds.
fn send_soon<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
    queue: TxQueueId,
    token: u64,
    bytes: &[u8],
) -> Result<TxTicket, String> {
    until(from, to, "a claim succeeds", |from| {
        try_send(&mut from.tx, queue, token, bytes)
    })
}

/// What arrives before a last datagram, which this sends now. A flush that cannot send
/// it yet is no failure: it is offered again, or queued again when it came back.
fn before_the_last<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
) -> Result<Vec<Arrived>, String> {
    let (route, queue) = open_queue_of(&mut from.tx, to.local, 1)?;
    let (mut waiting, mut last) = (None, None);
    until(from, to, "the last datagram is sent", |from| {
        if waiting.is_none() {
            waiting = try_send(&mut from.tx, queue, u64::MAX, LAST)?;
        }
        let Some(ticket) = waiting else {
            return Ok(None);
        };
        let mut report = TxReport::new();
        let stop = flush(&mut from.tx, queue, 1, &mut report);
        let entries = drain(&mut report);
        last = Some(stop);
        match entries.as_slice() {
            [entry] if entry.ticket == ticket => match entry.outcome {
                TxItemOutcome::Submitted { .. } => {
                    same("the stop of the last flush", &stop, &FlushStop::Exposed)?;
                    from.sent.push(ticket);
                    return Ok(Some(()));
                }
                TxItemOutcome::Pending { .. } if stays(stop) => return Ok(None),
                TxItemOutcome::Returned { reason } if comes_back(reason, stop) => {
                    waiting = None;
                    return Ok(None);
                }
                _ => {}
            },
            _ => {}
        }
        Err(format!(
            "the last flush stops with {stop:?} and reports {entries:?}"
        ))
    })
    .map_err(|error| match last {
        Some(stop) => format!("{error}; the last stop was {stop:?}"),
        None => error,
    })?;
    close_queue(&mut from.tx, route, queue)?;
    step("the last datagram arrives");
    let began = Instant::now();
    loop {
        from.drive()?;
        to.drive()?;
        let seen = &mut to.came.0;
        if let Some(at) = seen.iter().position(|came| came.bytes == LAST) {
            let after = seen.split_off(at);
            same("the datagrams from the last one on", &after.len(), &1)?;
            return Ok(std::mem::take(seen));
        }
        if began.elapsed() >= to.limit {
            return Err(format!(
                "the last datagram did not arrive within {:?}, after {} others",
                to.limit,
                seen.len()
            ));
        }
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// Whether a flush that stops so can leave an item in its queue for a moment only.
const fn stays(stop: FlushStop) -> bool {
    matches!(
        stop,
        FlushStop::WouldBlock
            | FlushStop::NoBuffers
            | FlushStop::Interrupted
            | FlushStop::PeerError
    )
}

/// Whether a flush that stops so can return an item for `reason`, for a moment only.
/// The contract names the stop without a link, and none for a next hop.
const fn comes_back(reason: ReturnReason, stop: FlushStop) -> bool {
    match reason {
        ReturnReason::LinkDown => matches!(stop, FlushStop::Queue(QueueError::NotActive)),
        ReturnReason::NeighbourUnresolved | ReturnReason::NeighbourTableFull => {
            !matches!(stop, FlushStop::Failed(_) | FlushStop::Faulted(_))
        }
        _ => false,
    }
}

/// Just `wanted` arrives, in this order, from the endpoint of `from` and in the
/// epoch of `to`. Nothing guesses how long silence takes: a last datagram
/// follows on the same path.
fn only<S: Backend, R: Backend>(from: &mut Side<S>, to: &mut Side<R>, wanted: &[Vec<u8>]) -> Done {
    let (source, epoch) = (from.local, to.rx.capabilities().epoch);
    let wanted: Vec<_> = wanted
        .iter()
        .map(|bytes| Arrived {
            bytes: bytes.clone(),
            source,
            epoch,
        })
        .collect();
    same("what arrived", &before_the_last(from, to)?, &wanted)
}

const PLENTY: Budget = Budget::new(256, 1 << 22, 256);

/// The authority of every queue here: not the first one, which a backend could
/// have made up.
fn authority() -> Authority {
    Authority::new(NonZeroU64::MIN.saturating_add(6))
}

fn open_queue(
    tx: &mut impl TxHalf,
    destination: SocketAddr,
) -> Result<(RouteId, TxQueueId), String> {
    open_queue_of(tx, destination, PENDING)
}

/// A queue with room for `pending` datagrams.
fn open_queue_of(
    tx: &mut impl TxHalf,
    destination: SocketAddr,
    pending: u16,
) -> Result<(RouteId, TxQueueId), String> {
    let route = tx
        .add_route(destination)
        .map_err(|error| format!("no route to {destination}: {error}"))?;
    let queue = tx
        .open_queue(TxQueueConfig::new(
            authority(),
            route,
            NonZeroU16::new(pending).unwrap_or(NonZeroU16::MIN),
        ))
        .map_err(|error| format!("no queue: {error}"))?;
    Ok((route, queue))
}

/// Closes an empty queue and its route.
fn close_queue(tx: &mut impl TxHalf, route: RouteId, queue: TxQueueId) -> Done {
    let closed = tx.close_queue(queue, &mut TxReport::new());
    holds(
        "an empty queue closes at once",
        closed.is_ok_and(|outcome| outcome.returned == 0 && !outcome.more),
    )?;
    same(
        "the removal of a route without a queue",
        &tx.remove_route(route),
        &Ok(()),
    )
}

/// Claims, fills and commits one datagram.
fn send(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    token: u64,
    bytes: &[u8],
) -> Result<TxTicket, String> {
    let frame = tx
        .claim_tx(queue, bytes.len())
        .map_err(|error| format!("the claim for item {token} is refused: {error}"))?;
    fill(frame, token, bytes)
}

/// Fills and commits a claimed frame.
fn fill(mut frame: impl TxFrame, token: u64, bytes: &[u8]) -> Result<TxTicket, String> {
    for (to, from) in frame.bytes_mut().iter_mut().zip(bytes) {
        *to = *from;
    }
    frame
        .commit(commit(bytes.len(), token))
        .map_err(|rejected| format!("the commit of item {token} is refused: {}", rejected.error))
}

const fn commit(len: usize, token: u64) -> Commit {
    Commit {
        len,
        token: SenderToken::new(token),
        options: TxOptions::none(),
    }
}

/// What a gate was asked.
#[derive(Debug, PartialEq, Eq)]
struct Question {
    authority: Authority,
    route: RouteId,
    epoch: BackendEpoch,
    tokens: Vec<u64>,
    lengths: Vec<u16>,
}

/// A gate with one answer, which keeps what it was asked.
struct Permit {
    count: u16,
    asked: Vec<Question>,
}

impl Permit {
    const fn new(count: u16) -> Self {
        Self {
            count,
            asked: Vec::new(),
        }
    }
}

impl SenderGate for Permit {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        self.asked.push(Question {
            authority: candidate.authority,
            route: candidate.route,
            epoch: candidate.epoch,
            tokens: candidate.tokens.iter().map(|token| token.get()).collect(),
            lengths: candidate.lengths.to_vec(),
        });
        NonZeroU16::new(self.count)
            .map_or(GateDecision::Deny, |count| GateDecision::Permit { count })
    }
}

/// Offers the whole queue to a gate that permits `permit` items.
fn flush(tx: &mut impl TxHalf, queue: TxQueueId, permit: u16, report: &mut TxReport) -> FlushStop {
    ask(tx, queue, &mut Permit::new(permit), report).stop
}

/// [`flush`] with the gate, which then knows what it was asked.
fn ask(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    gate: &mut Permit,
    report: &mut TxReport,
) -> FlushOutcome {
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MAX,
        max_bytes: u32::MAX,
    };
    tx.flush(request, gate, report)
}

/// A flush counts what it submitted, and nothing that it did not. Nothing is
/// asked of its operations: a kernel that watches the queue needs no call.
fn counts(what: &str, outcome: &FlushOutcome, items: &[Item]) -> Done {
    let bytes = items.iter().fold(0_u32, |sum, item| {
        sum.saturating_add(u32::try_from(item.bytes.len()).unwrap_or(u32::MAX))
    });
    let count = u16::try_from(items.len()).unwrap_or(u16::MAX);
    let Spent {
        datagrams,
        bytes: spent,
        ..
    } = outcome.spent;
    same(
        &format!("the counts of {what}"),
        &(outcome.submitted, outcome.bytes, datagrams, spent),
        &(count, bytes, u32::from(count), u64::from(bytes)),
    )
}

fn drain(report: &mut TxReport) -> Vec<TxEntry> {
    std::iter::from_fn(|| report.pop_front()).collect()
}

#[derive(Clone, PartialEq, Eq)]
struct Arrived {
    bytes: Vec<u8>,
    source: SocketAddr,
    epoch: BackendEpoch,
}

/// The length and the first bytes: a report of a whole datagram is too long to
/// read.
impl std::fmt::Debug for Arrived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let first: Vec<_> = self.bytes.iter().take(4).collect();
        write!(
            f,
            "{} bytes {first:?}.. from {} in ",
            self.bytes.len(),
            self.source
        )?;
        write!(f, "{:?}", self.epoch)
    }
}

#[derive(Debug, Default)]
struct Seen(Vec<Arrived>);

impl RxHandler for Seen {
    fn datagram(&mut self, datagram: RxDatagram<'_>) -> ControlFlow<()> {
        self.0.push(Arrived {
            bytes: datagram.bytes().to_vec(),
            source: datagram.source(),
            epoch: datagram.epoch(),
        });
        ControlFlow::Continue(())
    }

    fn dropped(&mut self, _drop: RxDrop) {}
}

/// Every entry is of the item in its place, with one outcome.
fn entries_are(
    entries: &[TxEntry],
    items: &[Item],
    outcome: impl Fn(TxItemOutcome) -> bool,
) -> Done {
    let found: Vec<_> = entries
        .iter()
        .map(|entry| (entry.ticket, entry.token.get(), usize::from(entry.len)))
        .collect();
    let wanted: Vec<_> = items
        .iter()
        .map(|item| (item.ticket, item.token, item.bytes.len()))
        .collect();
    same("the items in the report", &found, &wanted)?;
    match entries.iter().find(|entry| !outcome(entry.outcome)) {
        Some(entry) => Err(format!(
            "an item came back with the wrong outcome: {entry:?}"
        )),
        None => Ok(()),
    }
}

/// A reset or a retirement reported just the items that were not sent, those of
/// each of the `queues` in the order of their commits. It can also name one of
/// `sent` that it has no evidence of.
fn unsent_are(entries: Vec<TxEntry>, queues: &[&[Item]], mut sent: Vec<TxTicket>) -> Done {
    let mut left = Vec::new();
    for entry in entries {
        let known = sent.iter().position(|ticket| *ticket == entry.ticket);
        match known {
            Some(at) if entry.outcome == TxItemOutcome::Unknown => {
                let _ = sent.swap_remove(at);
            }
            _ => left.push(entry),
        }
    }
    for items in queues {
        let (of, others) = left
            .into_iter()
            .partition::<Vec<_>, _>(|entry| items.iter().any(|item| item.ticket == entry.ticket));
        entries_are(&of, items, |outcome| returned(outcome, ReturnReason::Reset))?;
        left = others;
    }
    same("the entries of no item", &left, &Vec::new())
}

fn identity<H: Harness>(harness: &mut H) -> Done {
    let side = here(harness)?;
    let capabilities = *side.tx.capabilities();
    same(
        "the capabilities of the RX half",
        side.rx.capabilities(),
        &capabilities,
    )?;
    same("the instance", &capabilities.instance, &InstanceId::FIRST)?;
    same("the first epoch", &capabilities.epoch, &BackendEpoch::FIRST)?;
    same(
        "the bound address",
        &capabilities.local.ip(),
        &harness.address(),
    )?;
    holds("the bound port is 0", capabilities.local.port() != 0)?;
    same(
        "the datagram limit of the RX half",
        &side.rx.max_datagram(),
        &capabilities.max_datagram,
    )?;
    same("the failure of a new TX half", &side.tx.failure(), &None)?;
    same("the failure of a new RX half", &side.rx.failure(), &None)
}

fn in_use<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let request = EndpointRequest::new(side.local);
    match side.backend.open(&request, identity_of(2)) {
        Err(error) if error.address_in_use() => Ok(()),
        Err(error) => Err(format!("an address in use is refused as \"{error}\"")),
        Ok(_) => Err("an address in use opened again".to_owned()),
    }
}

/// A group of the family of `address`.
fn a_group(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => IpAddr::from([239, 255, 0, 1]),
        IpAddr::V6(_) => IpAddr::from([0xff15, 0, 0, 0, 0, 0, 0, 1]),
    }
}

/// Whether `B` is written for a contract with the questions about addresses and
/// interfaces. A backend for an older one takes their defaults, which speak of the
/// operating system and not of its own addresses.
fn answers_for_addresses<B: Backend>() -> bool {
    B::CONTRACT.serves(ContractVersion::new(1, 1))
}

/// The backend has the address of an open endpoint, and no interface has the number
/// 0. The suite cannot tell which interface really has the address.
fn addresses<H: Harness>(harness: &mut H) -> Done {
    let side = here(harness)?;
    let local = side.local.ip();
    holds(
        "no interface of the backend has the address of an open endpoint",
        side.backend.owns_address(local),
    )?;
    let of_address = side.backend.interface_index(local);
    let to_address = side.backend.route_interface(local);
    holds(
        "the interface that has the address has the number 0",
        of_address != Some(0),
    )?;
    holds(
        "the interface to the address has the number 0",
        to_address != Some(0),
    )?;
    let named = side.tx.capabilities().interface;
    one_number(&side.backend, local, named)
}

/// An endpoint at `local` that names the interface `named` has the number that the
/// backend gives for its address, if it knows both.
fn one_number<B: Backend>(backend: &B, local: IpAddr, named: Option<u32>) -> Done {
    if let Some(named) = named {
        holds(
            "the interface that the endpoint names does not have its address",
            matches!(
                backend.on_interface(named, local),
                None | Some(OnInterface::Yes)
            ),
        )?;
    }
    match (named, backend.interface_index(local)) {
        (Some(named), Some(number)) if named != number => Err(format!(
            "the endpoint names the interface {named}, and its address is on {number}"
        )),
        _ => Ok(()),
    }
}

/// An endpoint that was not opened to send to groups takes no route to one.
fn no_group<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let group = SocketAddr::new(a_group(side.local.ip()), 4000);
    same(
        "a route to a group on an endpoint that asked for none",
        &side.tx.add_route(group).err(),
        &Some(RouteError::Unsupported),
    )
}

/// The settings for sends to groups come from one place, and none goes with the
/// timed route.
fn two_ways<H: Harness>(harness: &mut H) -> Done {
    let address = harness.address();
    let mut backend = harness.backend()?;
    let interface = match address {
        IpAddr::V4(address) => InterfaceSel::Address(address),
        IpAddr::V6(_) => InterfaceSel::Index(0),
    };
    let joined = MulticastConfig::new(a_group(address), interface);
    let mut instance = 0_u32;
    for (what, multicast, group_tx, etf_route) in [
        (
            "multicast and group_tx",
            Some(joined),
            Some(GroupTx::new()),
            false,
        ),
        ("etf_route and group_tx", None, Some(GroupTx::new()), true),
        ("etf_route and multicast", Some(joined), None, true),
    ] {
        let mut request = EndpointRequest::new(SocketAddr::new(address, 0));
        request.multicast = multicast;
        request.group_tx = group_tx;
        request.etf_route = etf_route;
        instance = instance.saturating_add(1);
        match backend.open(&request, identity_of(instance)) {
            Err(OpenError::InvalidConfig { .. }) => {}
            Err(error) => return Err(format!("{what} are refused as \"{error}\"")),
            Ok(_) => return Err(format!("an endpoint opened with {what}")),
        }
    }
    Ok(())
}

/// An endpoint that is to send to groups takes a route to one, also after a reset,
/// and sends to its peer as any other. Or the backend says that it cannot: at the
/// open, or at the reopen, where it looks for the interface again and can find
/// none. The suite sends nothing to the group: it sees neither the interface nor
/// the TTL on the wire, only the index that the backend names. A backend that
/// isolates paths has to name one, also after a reset, and it is never 0. It can be
/// another one then: an address can move. It is the number that the backend gives for
/// the address, if its contract has that question.
fn groups<H: Harness>(harness: &mut H) -> Done {
    let mut backend = harness.backend()?;
    let mut request = EndpointRequest::new(SocketAddr::new(harness.address(), 0));
    request.group_tx = Some(GroupTx::new());
    let refused = |error: OpenError, when: &str| match error {
        OpenError::InvalidConfig { field, .. } if field.starts_with("group_tx") => Ok(()),
        error => Err(format!(
            "an endpoint that sends to groups is refused {when} as \"{error}\", which does not name group_tx"
        )),
    };
    let opened = match backend.open(&request, identity_of(1)) {
        Err(error) => return refused(error, "at the open"),
        Ok(opened) => Opened::of(opened)?,
    };
    let isolates = backend.isolates_paths();
    let side = Side::with(backend, opened, harness.limit())?;
    let (mut here, mut there) = beside_a_peer(harness, side)?;
    request.local = here.local;
    let group = SocketAddr::new(a_group(here.local.ip()), 4000);
    for turn in ["at first", "after a reset"] {
        match here.tx.capabilities().interface {
            None if isolates => {
                return Err(format!(
                    "{turn}: the backend isolates paths and names no interface for groups"
                ));
            }
            Some(0) => return Err(format!("{turn}: the interface for groups has the index 0")),
            named if answers_for_addresses::<H::Backend>() => {
                one_number(&here.backend, here.local.ip(), named)
                    .map_err(|error| format!("{turn}: {error}"))?;
            }
            _ => {}
        }
        let (route, queue) =
            open_queue(&mut here.tx, group).map_err(|error| format!("{turn}: {error}"))?;
        greet(&mut here, &mut there).map_err(|error| format!("{turn}: {error}"))?;
        close_queue(&mut here.tx, route, queue)?;
        if turn == "at first" {
            here = match turned_as(here, &[], &request)? {
                Err(error) => return refused(error, "at the reopen"),
                Ok(side) => side,
            };
        }
    }
    Ok(())
}

/// An endpoint that is to be bound to the interface of its address opens, also after a
/// reset, and says what became of it: bound, and then it names the interface, or not,
/// and then it names none. One that does not know the request says that nothing was
/// asked, in both epochs. Each sends to its peer and hears from it, if that is on the
/// same interface. The suite has one interface: it does not see that nothing takes
/// another one. It asks for nothing if the backend has no number for the address. The
/// interface has an address then, and the backend does not deny it.
fn device<H: Harness>(harness: &mut H) -> Done {
    let address = harness.address();
    let mut backend = harness.backend()?;
    let Some(asked) = backend.interface_index(address).and_then(NonZeroU32::new) else {
        return Ok(());
    };
    holds(
        "the interface of an address has none for an endpoint that names none",
        address.is_ipv6() || backend.has_address(asked.get()) != Some(false),
    )?;
    // The peer is out of reach over this interface if another one leads to it.
    let to_peer = backend.route_interface(harness.peer_address());
    let reaches = to_peer.is_none_or(|over| over == asked.get());
    let mut request = EndpointRequest::new(SocketAddr::new(address, 0));
    request.device = Some(asked);
    let opened = Opened::of(
        backend
            .open(&request, identity_of(1))
            .map_err(|error| format!("an endpoint on its interface is refused: {error}"))?,
    )?;
    let here = Side::with(backend, opened, harness.limit())?;
    if !reaches {
        return bound(here.tx.capabilities(), asked).map(|_| ());
    }
    let (here, mut there) = beside_a_peer(harness, here)?;
    request.local = here.local;
    let known = bound(here.tx.capabilities(), asked)?;
    let mut here = match turned_as(here, &[], &request)? {
        Err(error) => return Err(format!("a reopen on its interface is refused: {error}")),
        Ok(side) => side,
    };
    let still =
        bound(here.tx.capabilities(), asked).map_err(|error| format!("after a reset: {error}"))?;
    same(
        "whether the backend knows the request after a reset",
        &still,
        &known,
    )?;
    greet(&mut here, &mut there).map_err(|error| format!("after a reset: {error}"))
}

/// What `capabilities` say of the binding to `asked` fits the interface that they
/// name; whether the backend knows the request.
fn bound(capabilities: &CapabilitySnapshot, asked: NonZeroU32) -> Result<bool, String> {
    let named = capabilities.interface;
    match capabilities.state(Capability::DeviceBinding) {
        CapabilityState::NotRequested => Ok(false),
        CapabilityState::Active if named == Some(asked.get()) => Ok(true),
        CapabilityState::Fallback(_) if named.is_none() => Ok(true),
        state => Err(format!(
            "an endpoint for the interface {asked} says {state:?} and names {named:?}"
        )),
    }
}

fn claims<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let to = SocketAddr::new(side.local.ip(), side.local.port());
    let (route, queue) = open_queue(&mut side.tx, to)?;
    let max = side.tx.capabilities().max_datagram;
    let tx = &mut side.tx;
    same(
        "a claim of nothing",
        &tx.claim_tx(queue, 0).err(),
        &Some(ClaimError::Empty),
    )?;
    let len = usize::from(max).saturating_add(1);
    same(
        "a claim above the limit",
        &tx.claim_tx(queue, len).err(),
        &Some(ClaimError::TooLarge { len, max }),
    )?;

    // More claims than any table of slots has: each gives its slot back.
    for at in 0..5_000 {
        match tx.claim_tx(queue, 8) {
            Ok(frame) => drop(frame),
            Err(error) => return Err(format!("dropped claims cost slots: {error} after {at}")),
        }
    }
    let refused = |tx: &mut TxOf<H::Backend>, len| match tx.claim_tx(queue, 8) {
        Ok(frame) => Ok(frame.commit(commit(len, 1)).err().map(|error| error.error)),
        Err(error) => Err(format!("no claim: {error}")),
    };
    same(
        "a commit of nothing",
        &refused(tx, 0)?,
        &Some(CommitError::Empty),
    )?;
    let long = refused(tx, usize::from(max).saturating_add(1))?;
    holds(
        "a commit above its claim was not refused for its length",
        matches!(long, Some(CommitError::LengthExceedsClaim { .. })),
    )?;

    for token in 0..u64::from(PENDING) {
        let _ = send(tx, queue, token, b"full")?;
    }
    same(
        "a claim on a full queue",
        &tx.claim_tx(queue, 8).err(),
        &Some(ClaimError::QueueFull {
            max_pending: PENDING,
        }),
    )?;
    same(
        "the removal of a route in use",
        &tx.remove_route(route),
        &Err(RouteError::InUse),
    )?;
    let _ = all_back(usize::from(PENDING), |report| tx.close_queue(queue, report))?;
    same(
        "a claim on a closed queue",
        &tx.claim_tx(queue, 8).err(),
        &Some(ClaimError::UnknownQueue),
    )?;
    same(
        "the removal of a free route",
        &tx.remove_route(route),
        &Ok(()),
    )?;
    same(
        "the removal of a route that is gone",
        &tx.remove_route(route),
        &Err(RouteError::Unknown),
    )
}

/// An endpoint that was not opened for the timed route opens no timed queue, and its
/// other queues take no send time and have no drops to tell. What is refused leaves
/// nothing behind.
fn untimed<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let local = side.local;
    let tx = &mut side.tx;
    let route = tx
        .add_route(local)
        .map_err(|error| format!("no route to {local}: {error}"))?;
    let mut config = TxQueueConfig::new(authority(), route, NonZeroU16::MIN);
    config.etf = Some(EtfQueue::new(1, 3, 1_000));
    match tx.open_queue(config) {
        Err(QueueError::EtfRefused | QueueError::EtfUnavailable { .. }) => {}
        other => {
            return Err(format!(
                "a timed queue on an endpoint without the timed route: {other:?}"
            ));
        }
    }
    same(
        "the removal of the route of a refused queue",
        &tx.remove_route(route),
        &Ok(()),
    )?;

    let (route, queue) = open_queue_of(tx, local, 1)?;
    let frame = tx
        .claim_tx(queue, 1)
        .map_err(|error| format!("no claim: {error}"))?;
    let timed = Commit {
        options: TxOptions::txtime(1),
        ..commit(1, 1)
    };
    let ticket = match frame.commit(timed) {
        Err(rejected) => {
            same(
                "a send time on a queue without the timed route",
                &rejected.error,
                &CommitError::UnsupportedOption,
            )?;
            // The frame is as good as before.
            fill(rejected.frame, 2, b"2")?
        }
        Ok(_) => return Err("a queue without the timed route takes a send time".to_owned()),
    };
    same(
        "the drops of a queue without the timed route",
        &tx.drain_etf(queue, &mut [ErrEntry::Truncated]),
        &Err(EtfDrainError::Queue(QueueError::EtfRefused)),
    )?;
    let found = all_back(1, |report| tx.close_queue(queue, report))?;
    let tickets: Vec<_> = found.iter().map(|entry| entry.ticket).collect();
    same("what the queue held", &tickets, &vec![ticket])?;
    same("the removal of its route", &tx.remove_route(route), &Ok(()))
}

/// A datagram in a queue.
#[derive(Debug, Clone)]
struct Item {
    ticket: TxTicket,
    token: u64,
    bytes: Vec<u8>,
}

/// Queues `count` items, each with bytes and, among its neighbours, a length of
/// its own.
fn queued(tx: &mut impl TxHalf, queue: TxQueueId, count: usize) -> Result<Vec<Item>, String> {
    (1_u8..)
        .take(count)
        .map(|token| {
            let bytes = vec![token; usize::from(token % 7).saturating_add(1)];
            let token = u64::from(token);
            Ok(Item {
                ticket: send(tx, queue, token, &bytes)?,
                token,
                bytes,
            })
        })
        .collect()
}

fn bytes_of(items: &[Item]) -> Vec<Vec<u8>> {
    items.iter().map(|item| item.bytes.clone()).collect()
}

/// More items than one report can hold.
const MANY: usize = TX_REPORT_CAPACITY + 6;

fn returned(outcome: TxItemOutcome, wanted: ReturnReason) -> bool {
    outcome == TxItemOutcome::Returned { reason: wanted }
}

/// What a cancel or a close gives back, `most` items at most, one report at a time.
fn all_back(
    most: usize,
    mut give_back: impl FnMut(&mut TxReport) -> Result<CancelOutcome, QueueError>,
) -> Result<Vec<TxEntry>, String> {
    let (mut found, mut report) = (Vec::new(), TxReport::new());
    loop {
        let outcome = give_back(&mut report)
            .map_err(|error| format!("the items do not come back: {error}"))?;
        let entries = drain(&mut report);
        same(
            "the count of returned items",
            &usize::from(outcome.returned),
            &entries.len(),
        )?;
        found.extend(entries);
        holds("more items come back than were queued", found.len() <= most)?;
        if !outcome.more {
            return Ok(found);
        }
        holds(
            "an empty report says that more follows",
            outcome.returned > 0,
        )?;
    }
}

/// A queue that closes takes no claim and no flush, and its gate is not asked.
fn is_closing(tx: &mut impl TxHalf, queue: TxQueueId) -> Done {
    same(
        "a claim between two calls of a close",
        &tx.claim_tx(queue, 8).err(),
        &Some(ClaimError::UnknownQueue),
    )?;
    let (mut gate, mut report) = (Permit::new(1), TxReport::new());
    let outcome = ask(tx, queue, &mut gate, &mut report);
    same(
        "the stop of a flush between two calls of a close",
        &outcome.stop,
        &FlushStop::Queue(QueueError::UnknownQueue),
    )?;
    counts("that flush", &outcome, &[])?;
    holds(
        "a flush between two calls of a close asks its gate or reports an item",
        gate.asked.is_empty() && report.is_empty(),
    )
}

/// A cancel and a close return every item once and in order, also when one
/// report cannot hold them. Between two calls of the close the queue is closed for
/// everything else.
fn returns<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let (_, queue) = open_queue(&mut side.tx, side.local)?;
    let tx = &mut side.tx;
    for closes in [false, true] {
        let items = queued(tx, queue, MANY)?;
        let (mut calls, mut between) = (0_u32, Ok(()));
        let found = all_back(MANY, |report| {
            if closes {
                if calls > 0 && between.is_ok() {
                    between = is_closing(tx, queue);
                }
                calls = calls.saturating_add(1);
                tx.close_queue(queue, report)
            } else {
                tx.cancel_pending(queue, report)
            }
        })?;
        between?;
        let reason = if closes {
            ReturnReason::QueueClosed
        } else {
            ReturnReason::Cancelled
        };
        entries_are(&found, &items, |outcome| returned(outcome, reason))?;
    }
    same(
        "a retry of a closed queue",
        &tx.retry_queue(queue),
        &Err(QueueError::UnknownQueue),
    )
}

fn carry<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    one_way(&mut here, &mut there).map_err(|error| format!("to the peer: {error}"))?;
    one_way(&mut there, &mut here).map_err(|error| format!("from the peer: {error}"))
}

/// Datagrams of several lengths, up to the shorter of the two limits, arrive
/// once and in order, with the address of the sender.
fn one_way<S: Backend, R: Backend>(from: &mut Side<S>, to: &mut Side<R>) -> Done {
    let (_, queue) = open_queue(&mut from.tx, to.local)?;
    let longest = from
        .tx
        .capabilities()
        .max_datagram
        .min(to.rx.max_datagram());
    let lengths = [1, 17, 512, usize::from(longest), 64, 2];
    let mut items = Vec::new();
    for (token, len) in (1_u8..).zip(lengths) {
        let bytes = vec![token; len];
        items.push(Item {
            ticket: send(&mut from.tx, queue, token.into(), &bytes)?,
            token: token.into(),
            bytes,
        });
    }
    let (mut report, mut entries) = (TxReport::new(), Vec::new());
    while entries.len() < items.len() {
        let left = u16::try_from(items.len().saturating_sub(entries.len())).unwrap_or(u16::MAX);
        same(
            "the stop of a flush",
            &flush(&mut from.tx, queue, left, &mut report),
            &FlushStop::Exposed,
        )?;
        let sent = drain(&mut report)
            .into_iter()
            .filter(|entry| !matches!(entry.outcome, TxItemOutcome::Pending { .. }));
        entries.extend(sent);
    }
    entries_are(&entries, &items, |outcome| {
        matches!(outcome, TxItemOutcome::Submitted { .. })
    })?;
    only(from, to, &bytes_of(&items))
}

/// A permit above the offer and a denial expose nothing, and a permit below it
/// exposes the head alone. The gate is asked once in each flush, about the
/// items as they are.
fn permits<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (route, queue) = open_queue(&mut here.tx, there.local)?;
    let items = queued(&mut here.tx, queue, 3)?;
    let mut report = TxReport::new();
    let broken = FlushStop::GateError {
        permitted: 4,
        offered: 3,
    };
    for (permit, stop, sent) in [
        (4, broken, 0),
        (0, FlushStop::GateDenied, 0),
        (1, FlushStop::Exposed, 1),
    ] {
        let mut gate = Permit::new(permit);
        let outcome = ask(&mut here.tx, queue, &mut gate, &mut report);
        let what = format!("a flush with a permit of {permit} for 3");
        same(&format!("the stop of {what}"), &outcome.stop, &stop)?;
        counts(&what, &outcome, items.get(..sent).unwrap_or_default())?;
        let question = Question {
            authority: authority(),
            route,
            epoch: here.tx.capabilities().epoch,
            tokens: items.iter().map(|item| item.token).collect(),
            lengths: items
                .iter()
                .map(|item| u16::try_from(item.bytes.len()).unwrap_or(u16::MAX))
                .collect(),
        };
        same("what the gate was asked", &gate.asked, &vec![question])?;
        let mut entries = drain(&mut report);
        let left = entries.split_off(sent.min(entries.len()));
        let (first, others) = items.split_at(sent);
        entries_are(&entries, first, |outcome| {
            matches!(outcome, TxItemOutcome::Submitted { .. })
        })?;
        // Behind a permitted head the contract leaves open which of the two it is.
        entries_are(&left, others, |outcome| match outcome {
            TxItemOutcome::Pending { cause } => {
                cause == PendingCause::GateDenied || sent > 0 && cause == PendingCause::NotAttempted
            }
            _ => false,
        })?;
        only(&mut here, &mut there, &bytes_of(first))
            .map_err(|error| format!("after a permit of {permit} for 3: {error}"))?;
    }
    Ok(())
}

fn budgets<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let mut items = Vec::new();
    for token in [1_u8, 2, 3, 4] {
        let bytes = vec![token; 100];
        items.push(Item {
            ticket: send(&mut here.tx, queue, token.into(), &bytes)?,
            token: token.into(),
            bytes,
        });
    }
    let wanted = bytes_of(&items);
    let mut left = items.as_slice();
    let mut report = TxReport::new();
    // The bound is inclusive, and what is past it is no candidate.
    let head = FlushStop::HeadExceedsBudget { head_len: 100 };
    for (max_datagrams, max_bytes, offered, stop) in [
        (u16::MAX, 99, 0, head),
        (1, 1_000, 1, FlushStop::Exposed),
        (u16::MAX, 200, 2, FlushStop::Exposed),
        (u16::MAX, 299, 1, FlushStop::Exposed),
        (u16::MAX, 299, 0, FlushStop::QueueEmpty),
    ] {
        let request = FlushRequest {
            queue,
            max_datagrams: NonZeroU16::new(max_datagrams).unwrap_or(NonZeroU16::MIN),
            max_bytes,
        };
        let mut gate = Permit::new(offered.max(1));
        let outcome = here.tx.flush(request, &mut gate, &mut report);
        report = TxReport::new();
        let asked = gate.asked.iter().map(|question| question.tokens.len());
        let what = format!("a flush of {max_datagrams} datagrams within {max_bytes} bytes");
        same(
            &what,
            &(asked.sum(), outcome.stop),
            &(usize::from(offered), stop),
        )?;
        let (first, others) = left.split_at(usize::from(offered).min(left.len()));
        counts(&what, &outcome, first)?;
        left = others;
    }
    only(&mut here, &mut there, &wanted)?;

    // The other way: the peer sends, and the backend under test receives.
    let (_, queue) = open_queue(&mut there.tx, here.local)?;
    let items = queued(&mut there.tx, queue, 8)?;
    let _ = flush(&mut there.tx, queue, 8, &mut report);
    let mut seen = Seen::default();
    step("datagrams arrive at the backend under test");
    let began = Instant::now();
    while seen.0.len() < 8 {
        if began.elapsed() >= here.limit {
            return Err(format!("{} of 8 datagrams arrived", seen.0.len()));
        }
        there.drive()?;
        here.poll()?;
        // In the first one the longest datagram has no room. A backend that
        // knows the lengths can still give the short ones.
        for budget in [
            Budget::new(8, 3, 8),
            Budget::new(2, 1 << 20, 8),
            Budget::new(8, 1 << 20, 1),
        ] {
            let before = seen.0.len();
            let outcome = here.rx.poll_rx(budget, &mut seen);
            let lent = seen.0.get(before..).unwrap_or_default();
            same(
                "the count of a poll",
                &usize::try_from(outcome.delivered).unwrap_or(usize::MAX),
                &lent.len(),
            )?;
            let bytes = lent.iter().map(|came| came.bytes.len()).sum::<usize>();
            let spent = outcome.spent;
            holds(
                "a poll spent less than it delivered",
                spent.datagrams >= outcome.delivered
                    && spent.bytes >= u64::try_from(bytes).unwrap_or(u64::MAX),
            )?;
            holds(
                "a poll went past its budget",
                spent.datagrams <= budget.datagrams()
                    && spent.ops <= budget.ops()
                    && spent.bytes <= budget.bytes(),
            )?;
        }
    }
    let came: Vec<_> = seen.0.into_iter().map(|came| came.bytes).collect();
    same("what arrived in these polls", &came, &bytes_of(&items))?;
    only(&mut there, &mut here, &[])
}

/// Hears whether an item of `done` is released once more.
struct Releases {
    /// The items whose storage was released with their submission.
    done: Vec<SubmissionId>,
    /// The first of them that an event names.
    again: Option<(SubmissionId, SenderToken)>,
}

impl CompletionHandler for Releases {
    fn event(&mut self, event: TxEvent) {
        if let TxEvent::Released { id, token } = event
            && self.done.contains(&id)
        {
            let _ = self.again.get_or_insert((id, token));
        }
    }
}

/// An item that a flush reported with [`Release::AtSubmission`] gets no
/// [`TxEvent::Released`]: not until it arrived, and not in the next calls. An
/// event after the last of these calls is not seen. For a backend that reports only
/// [`Release::Deferred`] there is nothing to compare, and the case passes.
fn releases<H: Harness>(harness: &mut H) -> Done {
    /// Calls for the completions once everything arrived.
    const MORE: u32 = 100;
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let items = queued(&mut here.tx, queue, 3)?;
    let mut heard = Releases {
        done: submit(&mut here, queue, &items)?
            .iter()
            .filter(|entry| {
                let release = Release::AtSubmission;
                entry.outcome == TxItemOutcome::Submitted { release }
            })
            .map(|entry| entry.ticket.id())
            .collect(),
        again: None,
    };
    step("the datagrams arrive");
    let (began, mut more) = (Instant::now(), 0_u32);
    while more < MORE {
        // Not the poll of the side, which hears no event.
        let _ = here.tx.poll_completions(PLENTY, &mut heard);
        if let Some((id, token)) = heard.again {
            return Err(format!(
                "item {} was released at its submission, and an event releases it again: {id:?}",
                token.get()
            ));
        }
        let _ = here.rx.poll_rx(PLENTY, &mut here.came);
        poll(&mut here.backend, here.began)?;
        there.drive()?;
        if there.came.0.len() >= items.len() {
            more = more.saturating_add(1);
        } else if began.elapsed() >= here.limit {
            return Err(format!("no 3 datagrams arrive within {:?}", here.limit));
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    Ok(())
}

/// Whether a claim that fails so can succeed later without a reset, when the items
/// before it were submitted.
const fn waits(error: ClaimError) -> bool {
    matches!(
        error,
        ClaimError::PoolExhausted | ClaimError::QueueFull { .. } | ClaimError::NotActive
    )
}

/// Submitted items can have all the slots. A claim then says that it is a matter of
/// time, and one succeeds later, with polls alone. In a backend that releases each
/// item with its submission every claim succeeds. A slot that is used again gives
/// another identity.
fn slots_come_back<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let slots = EndpointRequest::new(here.local).tx_slots.get();
    let (route, queue) = open_queue_of(&mut here.tx, there.local, slots)?;
    let mut identities = HashSet::new();
    // Without a poll, so that no completion is seen meanwhile.
    for token in 0..u64::from(slots).saturating_mul(2) {
        let frame = match here.tx.claim_tx(queue, 8) {
            Ok(frame) => frame,
            Err(error) if waits(error) => break,
            Err(error) => {
                return Err(format!(
                    "a claim fails while the slots are in use: {error}, after {token} items"
                ));
            }
        };
        let ticket = fill(frame, token, b"in use")?;
        holds(
            "two items have one identity",
            identities.insert(ticket.id()),
        )?;
        let mut report = TxReport::new();
        let stop = flush(&mut here.tx, queue, 1, &mut report);
        if stop != FlushStop::Exposed {
            // The device has no room or no link now: there is no more to fill.
            let _ = here.tx.cancel_pending(queue, &mut TxReport::new());
            break;
        }
    }
    until(
        &mut here,
        &mut there,
        "a slot comes back without a reset",
        |from| match from.tx.claim_tx(queue, 8) {
            Ok(frame) => {
                let ticket = fill(frame, u64::MAX, b"in use")?;
                holds(
                    "an item after a completion has the identity of an earlier one",
                    identities.insert(ticket.id()),
                )?;
                Ok(Some(()))
            }
            Err(error) if waits(error) => Ok(None),
            Err(error) => Err(format!("a claim fails for good: {error}")),
        },
    )?;
    let _ = all_back(1, |report| here.tx.close_queue(queue, report))?;
    same(
        "the removal of its route",
        &here.tx.remove_route(route),
        &Ok(()),
    )
}

/// A queue closes while its items are in flight, and another one opens, perhaps in its
/// place. The completions that come then make no room in the new one, release none of its
/// items and take none away.
fn late_completions<H: Harness>(harness: &mut H) -> Done {
    /// Items of each queue, and all that it has room for.
    const ROOM: u16 = 4;
    /// Calls for the completions once everything arrived.
    const MORE: u32 = 100;
    let (mut here, mut there) = both(harness)?;
    let (route, first) = open_queue_of(&mut here.tx, there.local, ROOM)?;
    let sent = queued(&mut here.tx, first, ROOM.into())?;
    // No poll from here to the new queue: its items wait before the completions come.
    leave(&mut here, first, &sent)?;
    let found = here.tx.close_queue(first, &mut TxReport::new());
    holds(
        "submitted items do not delay a close",
        found.is_ok_and(|outcome| outcome.returned == 0 && !outcome.more),
    )?;
    let room = NonZeroU16::new(ROOM).unwrap_or(NonZeroU16::MIN);
    let second = here
        .tx
        .open_queue(TxQueueConfig::new(authority(), route, room))
        .map_err(|error| format!("no queue after a close: {error}"))?;
    let items = queued(&mut here.tx, second, ROOM.into())?;
    let mut heard = Releases {
        done: items.iter().map(|item| item.ticket.id()).collect(),
        again: None,
    };
    step("the datagrams of the closed queue arrive");
    let (began, mut more) = (Instant::now(), 0_u32);
    while more < MORE {
        let _ = here.tx.poll_completions(PLENTY, &mut heard);
        same("the release of a pending item", &heard.again, &None)?;
        same(
            "a claim on a full queue after late completions",
            &here.tx.claim_tx(second, 8).err(),
            &Some(ClaimError::QueueFull { max_pending: ROOM }),
        )?;
        let _ = here.rx.poll_rx(PLENTY, &mut here.came);
        poll(&mut here.backend, here.began)?;
        there.drive()?;
        if there.came.0.len() >= sent.len() {
            more = more.saturating_add(1);
        } else if began.elapsed() >= here.limit {
            return Err(format!(
                "the datagrams of a closed queue do not arrive within {:?}",
                here.limit
            ));
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    let found = all_back(ROOM.into(), |report| here.tx.close_queue(second, report))?;
    entries_are(&found, &items, |outcome| {
        returned(outcome, ReturnReason::QueueClosed)
    })?;
    only(&mut here, &mut there, &bytes_of(&sent))
}

/// What a cancel and a close of a queue gave back never leaves.
fn came_back<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let mut report = TxReport::new();
    let _ = queued(&mut here.tx, queue, 3)?;
    let cancelled = here.tx.cancel_pending(queue, &mut report);
    let back = |outcome: CancelOutcome| (outcome.returned, outcome.more);
    same("a cancel of 3 items", &cancelled.map(back), &Ok((3, false)))?;
    let _ = drain(&mut report);
    only(&mut here, &mut there, &[]).map_err(|error| format!("after a cancel: {error}"))?;
    let _ = queued(&mut here.tx, queue, 3)?;
    let closed = here.tx.close_queue(queue, &mut report);
    same("a close with 3 items", &closed.map(back), &Ok((3, false)))?;
    only(&mut here, &mut there, &[]).map_err(|error| format!("after a close: {error}"))
}

fn join<B: Backend>(backend: &mut B, endpoint: &mut B::Endpoint, (tx, rx): Backs<B>) -> Done {
    backend
        .join(endpoint, tx, rx)
        .map_err(|error| format!("the halves do not join: {error}"))
}

/// The steps of a reset or of a retirement until it is done, or until it waits
/// if `waits`; returns what they reported.
fn steps<B: Backend>(
    backend: &mut B,
    (began, limit): (Instant, Duration),
    waits: bool,
    mut step_of: impl FnMut(&mut B, &mut TxReport) -> Result<Progress, OpenError>,
) -> Result<Vec<TxEntry>, String> {
    step("the reset or the retirement goes on");
    let (mut found, mut report, asked) = (Vec::new(), TxReport::new(), Instant::now());
    loop {
        poll(backend, began)?;
        let progress = step_of(backend, &mut report)
            .map_err(|error| format!("a reset or a retirement fails: {error}"))?;
        found.extend(drain(&mut report));
        match progress {
            Progress::Done if waits => return Err("it is done without its memory".to_owned()),
            Progress::Done => return Ok(found),
            Progress::NotYet if waits => return Ok(found),
            Progress::More => {}
            Progress::NotYet => std::thread::sleep(Duration::from_millis(1)),
        }
        if asked.elapsed() >= limit {
            return Err(format!("a reset or a retirement takes more than {limit:?}"));
        }
    }
}

/// What a call after a reset has to refuse until that is done.
fn not_reset<B: Backend>(backend: &mut B, endpoint: &mut B::Endpoint, local: SocketAddr) -> Done {
    same(
        "a reopen before the reset is done",
        &backend.reopen(endpoint, &EndpointRequest::new(local)).err(),
        &Some(OpenError::ResetIncomplete),
    )
}

/// Opens an endpoint again after its reset, at its address in its next epoch.
fn next_epoch<B: Backend>(
    backend: &mut B,
    endpoint: &mut B::Endpoint,
    request: &EndpointRequest,
    epoch: BackendEpoch,
) -> Result<(TxOf<B>, RxOf<B>), String> {
    let seats = backend.reopen(endpoint, request).map_err(not_again)?;
    in_next_epoch::<B>(seats, request, epoch)
}

fn not_again(error: OpenError) -> String {
    format!("the endpoint does not open again: {error}")
}

/// The halves of `seats`, which an endpoint got at `request` after `epoch`.
fn in_next_epoch<B: Backend>(
    seats: Seats<B>,
    request: &EndpointRequest,
    epoch: BackendEpoch,
) -> Result<(TxOf<B>, RxOf<B>), String> {
    let next = epoch
        .next()
        .map_err(|error| format!("no next epoch: {error}"))?;
    same("the next epoch", &seats.capabilities.epoch, &next)?;
    same(
        "the address after the reset",
        &seats.capabilities.local,
        &request.local,
    )?;
    halves::<B>(seats)
}

/// Resets the endpoint of `side`, whose reset returns the items of the `queues`,
/// and opens it again.
fn turned<B: Backend>(side: Side<B>, queues: &[&[Item]]) -> Result<Side<B>, String> {
    let request = EndpointRequest::new(side.local);
    turned_as(side, queues, &request)?.map_err(not_again)
}

/// [`turned`], opened again as `request` says. The inner error is that of the
/// reopen.
fn turned_as<B: Backend>(
    side: Side<B>,
    queues: &[&[Item]],
    request: &EndpointRequest,
) -> Result<Result<Side<B>, OpenError>, String> {
    side.is_quiet()?;
    let epoch = side.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
        came,
        sent,
    } = side;
    same(
        "a reset before the join",
        &backend.reset(&mut endpoint, &mut TxReport::new()).err(),
        &Some(OpenError::HalvesNotJoined),
    )?;
    let backs = (B::TxSeat::close(tx), B::RxSeat::close(rx));
    join(&mut backend, &mut endpoint, backs)?;
    not_reset(&mut backend, &mut endpoint, local)?;
    let found = steps(&mut backend, (began, limit), false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    unsent_are(found, queues, sent)?;
    let seats = match backend.reopen(&mut endpoint, request) {
        Ok(seats) => seats,
        Err(error) => return Ok(Err(error)),
    };
    let (tx, rx) = in_next_epoch::<B>(seats, request, epoch)?;
    Ok(Ok(Side {
        tx,
        rx,
        endpoint,
        backend,
        local,
        began,
        limit,
        came,
        sent: Vec::new(),
    }))
}

/// A reset returns the items that were not sent, once, and they never leave.
/// The next epoch works at the same address. The second reset has nothing to
/// return, and is asked for all the same.
fn reopens<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    for count in [MANY, 0] {
        let items = if count == 0 {
            Vec::new()
        } else {
            queued(&mut here.tx, queue, count)?
        };
        here = turned(here, &[&items])?;
        same(
            "a claim on a queue of an old epoch",
            &here.tx.claim_tx(queue, 8).err(),
            &Some(ClaimError::UnknownQueue),
        )?;
        greet(&mut here, &mut there).map_err(|error| format!("after a reset: {error}"))?;
        greet(&mut there, &mut here).map_err(|error| format!("after a reset: {error}"))?;
    }
    Ok(())
}

/// A reset returns the items of each queue in the order of their commits, also when
/// the slots under them came back from datagrams that were sent, in another order.
/// Each round sends a part of every queue and commits more behind the rest, until
/// the slots of both queues are out of order.
fn in_order<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, first) = open_queue(&mut here.tx, there.local)?;
    let (_, second) = open_queue(&mut here.tx, there.local)?;
    let queues = [first, second];
    let mut items = [Vec::new(), Vec::new()];
    for round in 0..ROUNDS {
        // Behind those that the round before has left.
        let more = if round == 0 { EACH } else { EACH / 2 };
        for token in 1..=more {
            for (queue, items) in queues.into_iter().zip(&mut items) {
                let bytes = vec![token; usize::from(token % 7).saturating_add(1)];
                let token = u64::from(token);
                items.push(Item {
                    ticket: send_soon(&mut here, &mut there, queue, token, &bytes)?,
                    token,
                    bytes,
                });
            }
        }
        let [of_first, of_second] = &items;
        let mixed = |items: &[Item]| !items.is_sorted_by_key(|item| item.ticket.id().slot());
        let last = round.saturating_add(1) == ROUNDS;
        if last || round > 0 && mixed(of_first) && mixed(of_second) {
            return turned(here, &[of_first, of_second]).map(|_| ());
        }
        for (queue, items) in queues.into_iter().zip(&mut items) {
            // Not all of them: a backend that always takes its lowest free slot mixes
            // the slots only behind items that wait.
            let rest = items.split_off(usize::from(EACH / 2));
            let sent = std::mem::replace(items, rest);
            // Few at a time: a backend can offer fewer than the queue holds.
            for some in sent.chunks(8) {
                let permit = u16::try_from(some.len()).unwrap_or(u16::MAX);
                let mut report = TxReport::new();
                let stop = flush(&mut here.tx, queue, permit, &mut report);
                same("the stop of a flush", &stop, &FlushStop::Exposed)?;
                let tickets = submitted(&mut report);
                let wanted: Vec<_> = some.iter().map(|item| item.ticket).collect();
                same("what a flush submitted", &tickets, &wanted)?;
                here.sent.extend(tickets);
            }
            only(&mut here, &mut there, &bytes_of(&sent))?;
        }
    }
    Ok(())
}

/// Datagrams of [`in_order`] that wait in each of its two queues. Half of them
/// leave in a round.
const EACH: u8 = 40;
/// A backend that takes its lowest free slot, or the one that came back last, needs
/// two rounds. One that takes its slots in turn has to come to the end of them.
const ROUNDS: usize = 8;

/// A reset that waits is not done: the endpoint does not open again and does not
/// retire meanwhile.
fn memory<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let (_, queue) = open_queue(&mut side.tx, side.local)?;
    let items = queued(&mut side.tx, queue, 3)?;
    let epoch = side.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
        ..
    } = side;
    cause(harness, Fault::MemoryHeld)?;
    let backs = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    join(&mut backend, &mut endpoint, backs)?;
    let time = (began, limit);
    let mut found = steps(&mut backend, time, true, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    not_reset(&mut backend, &mut endpoint, local)?;
    same(
        "a retirement while a reset runs",
        &backend.retire(&mut endpoint, &mut TxReport::new()).err(),
        &Some(OpenError::ResetIncomplete),
    )?;
    cause(harness, Fault::MemoryBack)?;
    found.extend(steps(&mut backend, time, false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?);
    entries_are(&found, &items, |outcome| {
        returned(outcome, ReturnReason::Reset)
    })?;
    next_epoch(
        &mut backend,
        &mut endpoint,
        &EndpointRequest::new(local),
        epoch,
    )
    .map(|_| ())
}

/// Opens an endpoint at `local`, where an older one has just ended. The address
/// is free after one poll of the backend. The room can take longer: a backend can
/// find out that the device has nothing of the old one any more only in calls of
/// an endpoint that is open, and `calls` makes them.
fn opens_again<B: Backend>(
    backend: &mut B,
    mut calls: impl FnMut(),
    local: SocketAddr,
    instance: u32,
    (began, limit): (Instant, Duration),
) -> Result<(B::Endpoint, Seats<B>), String> {
    step("the address of an endpoint that is gone opens again");
    let request = EndpointRequest::new(local);
    let asked = Instant::now();
    loop {
        poll(backend, began)?;
        match backend.open(&request, identity_of(instance)) {
            Ok(opened) => return Ok(opened),
            Err(OpenError::NoCapacity) if asked.elapsed() < limit => {
                calls();
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                return Err(format!("the address of an endpoint that is gone: {error}"));
            }
        }
    }
}

/// The address of an endpoint that has ended is free after one poll, also when no
/// other endpoint is open. The backend can still lack the room for a new one.
fn is_free<B: Backend>(backend: &mut B, local: SocketAddr, instance: u32, began: Instant) -> Done {
    poll(backend, began)?;
    match backend.open(&EndpointRequest::new(local), identity_of(instance)) {
        Ok(_) | Err(OpenError::NoCapacity) => Ok(()),
        Err(error) => Err(format!("the address of an endpoint that is gone: {error}")),
    }
}

/// An endpoint keeps its share of the backend during a reset: it opens again also
/// when nothing is left for another one.
fn keeps_its_share<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    cause(harness, Fault::NoRoom)?;
    let request = EndpointRequest::new(SocketAddr::new(side.local.ip(), 0));
    same(
        "an open without room for another endpoint",
        &side.backend.open(&request, identity_of(2)).err(),
        &Some(OpenError::NoCapacity),
    )?;
    turned(side, &[]).map(|_| ())
}

/// A retirement returns the items that were not sent, as a reset does, and gives
/// the address back.
fn retires<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let (local, began) = (side.local, side.began);
    let items = retired(&mut side.tx, local)?;
    let mut backend = ended(side, &items)?;
    is_free(&mut backend, local, 2, began)
}

/// What a retirement returned never leaves: a new endpoint at the same address
/// sends the last datagram.
fn retired_for_good<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let mut other = second(&mut here.backend, here.local)?;
    let calls = || other.drive(&mut Seen::default());
    let items = retired(&mut here.tx, there.local)?;
    let (local, began, limit) = (here.local, here.began, here.limit);
    let mut backend = ended(here, &items)?;
    let opened = opens_again(&mut backend, calls, local, 3, (began, limit))?;
    let opened = Opened::of(opened)?;
    let mut here = Side {
        tx: opened.tx,
        rx: opened.rx,
        endpoint: opened.endpoint,
        backend,
        local,
        began,
        limit,
        came: Seen::default(),
        sent: Vec::new(),
    };
    greet(&mut here, &mut there)
}

/// How the driver gives up an endpoint.
#[derive(Clone, Copy)]
enum GivenUp {
    /// Its halves are dropped on their threads, and nothing comes back.
    HalvesDropped,
    /// The endpoint is dropped while its halves are out, and these close later.
    First,
    /// Its halves closed and never joined, as when the join failed.
    Closed,
    Joined,
    /// After one step of its reset. That is not done if more items wait than a report
    /// can hold, for which the backend can lack the room.
    InReset,
    /// As in its reset.
    InRetirement,
}

const GIVEN_UP: [GivenUp; 6] = [
    GivenUp::HalvesDropped,
    GivenUp::First,
    GivenUp::Closed,
    GivenUp::Joined,
    GivenUp::InReset,
    GivenUp::InRetirement,
];

/// What waited in an endpoint does not leave once that is dropped with its halves.
/// The first endpoint of the backend sends the last datagrams, before a new endpoint
/// has the address and after it.
fn gone_for_good<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let time = (here.began, here.limit);
    let mut other = second(&mut here.backend, here.local)?;
    let local = other.local;
    let mut when = "";
    for (instance, how) in (3..).zip(GIVEN_UP) {
        let (_, queue) = open_queue(&mut other.tx, there.local)?;
        let mut queued = false;
        until(&mut here, &mut there, "an item waits in its queue", |_| {
            other.drive(&mut Seen::default());
            queued = queued || try_send(&mut other.tx, queue, 0, GREETING)?.is_some();
            let mut report = TxReport::new();
            let _ = flush(&mut other.tx, queue, 0, &mut report);
            let entries = drain(&mut report);
            let waits = |entry: &TxEntry| matches!(entry.outcome, TxItemOutcome::Pending { .. });
            if entries.iter().any(waits) {
                return Ok(Some(()));
            }
            // It can come back.
            queued = queued && entries.is_empty();
            Ok(None)
        })?;
        // A new endpoint can have room for one item alone.
        for _ in 1..MANY {
            if try_send(&mut other.tx, queue, 0, GREETING)?.is_none() {
                break;
            }
        }
        when = give_up(&mut here.backend, other, how)?;
        nothing_of(&mut here, &mut there, when)?;
        let (tx, rx) = (&mut here.tx, &mut here.rx);
        let calls = || {
            let _ = tx.poll_completions(PLENTY, &mut Unheard);
            let _ = rx.poll_rx(PLENTY, &mut here.came);
        };
        other = Opened::of(opens_again(
            &mut here.backend,
            calls,
            local,
            instance,
            time,
        )?)?;
    }
    nothing_of(&mut here, &mut there, when)
}

/// Nothing arrives before a last datagram, nor before another one, in case the items
/// of the endpoint that is gone leave with the flush of the first.
fn nothing_of<S: Backend, R: Backend>(here: &mut Side<S>, there: &mut Side<R>, when: &str) -> Done {
    for _ in 0..2 {
        only(here, there, &[]).map_err(|error| format!("an endpoint dropped {when}: {error}"))?;
    }
    Ok(())
}

/// Drops `opened` and all that its halves gave back. Says in which state it was.
fn give_up<B: Backend>(
    backend: &mut B,
    opened: Opened<B>,
    how: GivenUp,
) -> Result<&'static str, String> {
    let failed = |error| format!("a reset or a retirement fails: {error}");
    if let GivenUp::HalvesDropped | GivenUp::First = how {
        let Opened {
            tx, rx, endpoint, ..
        } = opened;
        if let GivenUp::First = how {
            drop(endpoint);
            drop((B::TxSeat::close(tx), B::RxSeat::close(rx)));
            return Ok("before its halves");
        }
        drop((tx, rx));
        drop(endpoint);
        return Ok("with halves that were not closed");
    }
    let (mut endpoint, backs) = opened.close();
    if let GivenUp::Closed = how {
        drop(backs);
        return Ok("with halves that did not join");
    }
    join(backend, &mut endpoint, backs)?;
    let mut report = TxReport::new();
    Ok(match how {
        GivenUp::InReset => match backend.reset(&mut endpoint, &mut report).map_err(failed)? {
            Progress::Done => "after its reset",
            _ => "in its reset",
        },
        GivenUp::InRetirement => {
            match backend.retire(&mut endpoint, &mut report).map_err(failed)? {
                Progress::Done => "after its retirement",
                _ => "in its retirement",
            }
        }
        _ => "with its halves joined",
    })
}

/// More items than one report can hold, in a queue to `destination`, for a
/// retirement to find.
fn retired(tx: &mut impl TxHalf, destination: SocketAddr) -> Result<Vec<Item>, String> {
    let (_, queue) = open_queue(tx, destination)?;
    queued(tx, queue, MANY)
}

/// Retires the endpoint of `side`, whose retirement returns `items`, and drops it.
fn ended<B: Backend>(side: Side<B>, items: &[Item]) -> Result<B, String> {
    side.is_quiet()?;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        began,
        limit,
        sent,
        ..
    } = side;
    let backs = (B::TxSeat::close(tx), B::RxSeat::close(rx));
    join(&mut backend, &mut endpoint, backs)?;
    let found = steps(&mut backend, (began, limit), false, |backend, report| {
        backend.retire(&mut endpoint, report)
    })?;
    unsent_are(found, &[items], sent)?;
    Ok(backend)
}

/// A second endpoint beside the one at `local`. Its port is named, as for the
/// second endpoint of the cases with a driver.
fn second<B: Backend>(backend: &mut B, local: SocketAddr) -> Result<Opened<B>, String> {
    beside(local.port(), |port| {
        let request = EndpointRequest::new(SocketAddr::new(local.ip(), port));
        Opened::new(backend, &request, 2)
    })
}

/// An endpoint sends and receives as before while the reset of another one of its
/// backend waits for memory, and once that is done.
fn others_go_on_meanwhile<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let (_, back) = open_queue(&mut there.tx, here.local)?;
    let goes_on = |here: &mut Side<H::Backend>, there: &mut Side<H::Peer>, when: &str| {
        let items = queued(&mut here.tx, queue, 3)?;
        sends(here, there, queue, &items)
            .and_then(|()| queued(&mut there.tx, back, 3))
            .and_then(|items| sends(there, here, back, &items))
            .map_err(|error| format!("the other endpoint {when}: {error}"))
    };
    let other = second(&mut here.backend, here.local)?;
    let time = (here.began, here.limit);
    cause(harness, Fault::MemoryHeld)?;
    let (mut endpoint, backs) = other.close();
    join(&mut here.backend, &mut endpoint, backs)?;
    let _ = steps(&mut here.backend, time, true, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    goes_on(&mut here, &mut there, "waits in its reset")?;
    cause(harness, Fault::MemoryBack)?;
    let _ = steps(&mut here.backend, time, false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    goes_on(&mut here, &mut there, "is reset")
}

/// A reopen at the address of another endpoint is refused, as in use or, by a
/// backend that never moves an endpoint, as no address for this one. It takes no
/// epoch: the endpoint opens at its own address in the next one, also after two of
/// them.
fn reopen_in_use<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let other = second(&mut side.backend, side.local)?;
    let epoch = side.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
        ..
    } = side;
    let backs = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    join(&mut backend, &mut endpoint, backs)?;
    let _ = steps(&mut backend, (began, limit), false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    let taken = EndpointRequest::new(other.local);
    let mut stays = false;
    for _ in 0..2 {
        match backend.reopen(&mut endpoint, &taken) {
            Err(error) if error.address_in_use() => {}
            Err(OpenError::InvalidConfig { field: "local", .. }) => stays = true,
            Err(error) => {
                return Err(format!(
                    "a reopen at the address of another endpoint is refused as \"{error}\""
                ));
            }
            Ok(_) => return Err("a reopen took an address in use".to_owned()),
        }
        poll(&mut backend, began)?;
    }
    if stays {
        // It has to be the address that it refuses, not that it is in use: only
        // for that error does the driver try again.
        drop(other);
        poll(&mut backend, began)?;
        let refused = backend.reopen(&mut endpoint, &taken).err();
        holds(
            "an address in use is refused as one that the endpoint cannot have",
            matches!(
                refused,
                Some(OpenError::InvalidConfig { field: "local", .. })
            ),
        )?;
    }
    next_epoch(
        &mut backend,
        &mut endpoint,
        &EndpointRequest::new(local),
        epoch,
    )
    .map(|_| ())
}

/// An endpoint sends and receives after its own reset, with another one of its
/// backend open. It then does so while that one is joined, reset, open again and
/// retired, after that one is gone, and when the driver drops one whose halves
/// are out. What waited in its queue meanwhile leaves too, what the device had for
/// it still arrives, and its address stays its own.
fn others_go_on<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let mut other = second(&mut here.backend, here.local)?;
    here = turned(here, &[])?;
    greet(&mut here, &mut there).map_err(|error| format!("after its own reset: {error}"))?;
    greet(&mut there, &mut here).map_err(|error| format!("after its own reset: {error}"))?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let (_, back) = open_queue(&mut there.tx, here.local)?;
    let mut waiting = queued(&mut here.tx, queue, 3)?;
    let failed = |when: &str, error| format!("the other endpoint {when}: {error}");
    let mut goes_on = |here: &mut Side<H::Backend>, there: &mut Side<H::Peer>, when: &str| {
        let refused = here
            .backend
            .open(&EndpointRequest::new(here.local), identity_of(3))
            .is_err();
        holds("the address of the open one opened again", refused)
            .and_then(|()| sends(here, there, queue, &waiting))
            .map_err(|error| failed(when, error))?;
        let items = queued(&mut there.tx, back, 3)?;
        sends(there, here, back, &items).map_err(|error| failed(when, error))?;
        waiting = queued(&mut here.tx, queue, 3)?;
        Ok::<_, String>(())
    };

    let (local, epoch) = (other.local, other.tx.capabilities().epoch);
    let time = (here.began, here.limit);
    goes_on(&mut here, &mut there, "is open")?;
    let items = queued(&mut there.tx, back, 3)?;
    leave(&mut there, back, &items)?;
    passes(&mut there, &mut here, &mut other)?;
    let (mut endpoint, backs) = other.close();
    join(&mut here.backend, &mut endpoint, backs)?;
    let _ = steps(&mut here.backend, time, false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    only(&mut there, &mut here, &bytes_of(&items)).map_err(|error| failed("is reset", error))?;
    goes_on(&mut here, &mut there, "is reset")?;

    let (tx, rx) = next_epoch(
        &mut here.backend,
        &mut endpoint,
        &EndpointRequest::new(local),
        epoch,
    )?;
    goes_on(&mut here, &mut there, "is open again")?;
    let backs = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    join(&mut here.backend, &mut endpoint, backs)?;
    goes_on(&mut here, &mut there, "is joined")?;
    let items = queued(&mut there.tx, back, 3)?;
    leave(&mut there, back, &items)?;
    let _ = steps(&mut here.backend, time, false, |backend, report| {
        backend.retire(&mut endpoint, report)
    })?;
    only(&mut there, &mut here, &bytes_of(&items)).map_err(|error| failed("is retired", error))?;
    goes_on(&mut here, &mut there, "is retired")?;
    drop(endpoint);
    goes_on(&mut here, &mut there, "is gone")?;

    let (tx, rx) = (&mut here.tx, &mut here.rx);
    let calls = || {
        let _ = tx.poll_completions(PLENTY, &mut Unheard);
        let _ = rx.poll_rx(PLENTY, &mut here.came);
    };
    let given_up = opens_again(&mut here.backend, calls, local, 4, time)?;
    let Opened {
        tx, rx, endpoint, ..
    } = Opened::<H::Backend>::of(given_up)?;
    drop(endpoint);
    goes_on(&mut here, &mut there, "is dropped with its halves out")?;
    drop((
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    ));
    goes_on(&mut here, &mut there, "has closed the halves it left")
}

/// Lets the RX half of `other` pass by what waits for `to`, the first endpoint
/// of its backend, which nobody polls meanwhile. A datagram for `other` itself
/// comes behind that on the wire. A backend can hold it back until `to` is
/// polled, so that it does not come is no failure.
fn passes<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
    other: &mut Opened<R>,
) -> Done {
    let (route, queue) = open_queue(&mut from.tx, other.local)?;
    let (mut seen, mut report) = (Seen::default(), TxReport::new());
    for _ in 0..100 {
        let _ = send(&mut from.tx, queue, 0, GREETING)?;
        let _ = flush(&mut from.tx, queue, 1, &mut report);
        report = TxReport::new();
        let _ = from.tx.cancel_pending(queue, &mut report);
        report = TxReport::new();
        from.drive()?;
        to.poll()?;
        std::thread::sleep(Duration::from_millis(1));
        other.drive(&mut seen);
        if !seen.0.is_empty() {
            break;
        }
    }
    close_queue(&mut from.tx, route, queue)?;
    match seen.0.iter().find(|came| came.bytes != GREETING) {
        Some(came) => Err(format!(
            "something else than a greeting reached the other endpoint: {came:?}"
        )),
        None => Ok(()),
    }
}

/// Sends the `items` of `queue`, and just these arrive.
fn sends<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
    queue: TxQueueId,
    items: &[Item],
) -> Done {
    leave(from, queue, items)?;
    only(from, to, &bytes_of(items))
}

/// Submits the `items` of `queue`.
fn leave<S: Backend>(from: &mut Side<S>, queue: TxQueueId, items: &[Item]) -> Done {
    submit(from, queue, items).map(drop)
}

/// [`leave`], with the entries of the report.
fn submit<S: Backend>(
    from: &mut Side<S>,
    queue: TxQueueId,
    items: &[Item],
) -> Result<Vec<TxEntry>, String> {
    let permit = u16::try_from(items.len()).unwrap_or(u16::MAX);
    let mut report = TxReport::new();
    same(
        "the stop of a flush",
        &flush(&mut from.tx, queue, permit, &mut report),
        &FlushStop::Exposed,
    )?;
    let entries = drain(&mut report);
    entries_are(&entries, items, |outcome| {
        matches!(outcome, TxItemOutcome::Submitted { .. })
    })?;
    Ok(entries)
}

/// The halves of two endpoints do not join, whichever of the two is the foreign
/// one. The backend drops them and goes on, and the addresses are free once the
/// endpoints are gone. Halves of an older epoch cannot come here: an endpoint
/// opens again only after its own have joined.
fn joins<H: Harness>(harness: &mut H) -> Done {
    let side = here(harness)?;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        ..
    } = side;
    let other = second(&mut backend, local)?;
    let other_local = other.local;
    let (other, (other_tx, other_rx)) = other.close();
    let (tx, rx) = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    for joined in [
        backend.join(&mut endpoint, tx, other_rx),
        backend.join(&mut endpoint, other_tx, rx),
    ] {
        same(
            "a join of the halves of two endpoints",
            &joined,
            &Err(OpenError::HalvesNotJoined),
        )?;
    }
    drop((endpoint, other));
    is_free(&mut backend, local, 3, began)?;
    is_free(&mut backend, other_local, 4, began)
}

/// The driver can drop an endpoint while its halves are out, or its seats, in its
/// first epoch and in a later one. Its address does not open again meanwhile,
/// unless the old seats no longer open, and does so in the end. Each half is once
/// the last one, and each seat opens once after the other half has closed.
fn outlives<H: Harness>(harness: &mut H) -> Done {
    let Side {
        tx,
        rx,
        endpoint,
        mut backend,
        local,
        began,
        limit,
        ..
    } = here(harness)?;
    let (request, time) = (EndpointRequest::new(local), (began, limit));
    let mut other = second(&mut backend, local)?;
    let mut instances = 3..;
    let mut next = || instances.next().unwrap_or(u32::MAX);
    let mut calls = || other.drive(&mut Seen::default());
    let mut opened = Opened::<H::Backend> {
        tx,
        rx,
        endpoint,
        local,
    };
    for (resets, last) in [false, true]
        .into_iter()
        .flat_map(|resets| AGENTS.map(|last| (resets, last)))
    {
        if resets {
            let epoch = opened.tx.capabilities().epoch;
            let (mut endpoint, backs) = opened.close();
            join(&mut backend, &mut endpoint, backs)?;
            let _ = steps(&mut backend, time, false, |backend, report| {
                backend.reset(&mut endpoint, report)
            })?;
            let (tx, rx) = next_epoch(
                &mut backend,
                &mut endpoint,
                &EndpointRequest::new(local),
                epoch,
            )?;
            opened = Opened {
                tx,
                rx,
                endpoint,
                local,
            };
        }
        let Opened {
            tx, rx, endpoint, ..
        } = opened;
        drop(endpoint);
        keeps_its_address(&mut backend, local, (Some(tx), Some(rx)), last, &mut next).map_err(
            |error| {
                let epoch = if resets { "a later" } else { "the first" };
                format!("halves of an endpoint dropped in {epoch} epoch: {error}")
            },
        )?;
        opened = Opened::of(opens_again(&mut backend, &mut calls, local, next(), time)?)?;
    }
    drop(opened.close());

    for last in AGENTS {
        let (endpoint, seats) = opens_again(&mut backend, &mut calls, local, next(), time)?;
        drop(endpoint);
        let early = backend.open(&request, identity_of(next())).is_ok();
        let (tx, rx) = (seats.tx.open().ok(), seats.rx.open().ok());
        holds(
            "an old seat opened at an address that a new endpoint has",
            !early || tx.is_none() && rx.is_none(),
        )?;
        keeps_its_address(&mut backend, local, (tx, rx), last, &mut next)
            .map_err(|error| format!("halves that opened late: {error}"))?;
    }

    for last in AGENTS {
        let (endpoint, seats) = opens_again(&mut backend, &mut calls, local, next(), time)?;
        drop(endpoint);
        let Seats { tx, rx, .. } = seats;
        let mut early = || backend.open(&request, identity_of(next())).is_ok();
        let (early, late) = match last {
            AgentKind::Sender => {
                drop(rx.open().map(<H::Backend as Backend>::RxSeat::close));
                (early(), (tx.open().ok(), None))
            }
            AgentKind::Receiver => {
                drop(tx.open().map(<H::Backend as Backend>::TxSeat::close));
                (early(), (None, rx.open().ok()))
            }
        };
        holds(
            "the last seat opened at an address that a new endpoint has",
            !early || late.0.is_none() && late.1.is_none(),
        )?;
        keeps_its_address(&mut backend, local, late, last, &mut next)
            .map_err(|error| format!("a half that opened after the other closed: {error}"))?;
    }
    opens_again(&mut backend, &mut calls, local, next(), time).map(|_| ())
}

const AGENTS: [AgentKind; 2] = [AgentKind::Sender, AgentKind::Receiver];

/// The halves that an endpoint can have, once its agents tried to open them.
type Late<B> = (Option<TxOf<B>>, Option<RxOf<B>>);

/// The address of a dropped endpoint does not open while a half of it is open.
/// Closes the halves, that of `last` as the last one.
fn keeps_its_address<B: Backend>(
    backend: &mut B,
    local: SocketAddr,
    (mut tx, mut rx): Late<B>,
    last: AgentKind,
    next: &mut impl FnMut() -> u32,
) -> Done {
    let request = EndpointRequest::new(local);
    let mut refused = |(tx, rx): (bool, bool)| {
        let open = match (tx, rx) {
            (true, true) => "both halves were",
            (true, false) => "the TX half was",
            (false, true) => "the RX half was",
            (false, false) => return Ok(()),
        };
        holds(
            &format!("the address opened again while {open} open"),
            backend.open(&request, identity_of(next())).is_err(),
        )
    };
    refused((tx.is_some(), rx.is_some()))?;
    match last {
        AgentKind::Sender => drop(rx.take().map(B::RxSeat::close)),
        AgentKind::Receiver => drop(tx.take().map(B::TxSeat::close)),
    }
    refused((tx.is_some(), rx.is_some()))?;
    drop((tx.map(B::TxSeat::close), rx.map(B::RxSeat::close)));
    Ok(())
}

/// An agent can still open its seat when the endpoint and the backend are gone:
/// it gets a half, which closes, or an error.
fn seats_outlive<H: Harness>(harness: &mut H) -> Done {
    let mut backend = harness.backend()?;
    let request = EndpointRequest::new(SocketAddr::new(harness.address(), 0));
    let (endpoint, seats) = backend
        .open(&request, InstanceId::FIRST)
        .map_err(|error| format!("no endpoint: {error}"))?;
    drop(endpoint);
    drop(backend);
    step("the seats open without their backend");
    if let Ok(tx) = seats.tx.open() {
        drop(<H::Backend as Backend>::TxSeat::close(tx));
    }
    if let Ok(rx) = seats.rx.open() {
        drop(<H::Backend as Backend>::RxSeat::close(rx));
    }
    Ok(())
}

/// Without a link only a claim and a flush are refused, and the same queue
/// sends again in the same epoch.
fn link<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let epoch = here.tx.capabilities().epoch;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let items = queued(&mut here.tx, queue, 3)?;
    cause(harness, Fault::LinkDown)?;
    step("the backend sees that its link is down");
    let began = Instant::now();
    loop {
        here.poll()?;
        match here.tx.claim_tx(queue, 8).err() {
            Some(ClaimError::NotActive) => break,
            Some(error) => return Err(format!("a claim without a link: {error}")),
            None if began.elapsed() >= here.limit => {
                return Err("a claim goes on without a link".to_owned());
            }
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MIN,
        max_bytes: u32::MAX,
    };
    let mut gate = Permit::new(1);
    let mut report = TxReport::new();
    let outcome = here.tx.flush(request, &mut gate, &mut report);
    let refused = FlushStop::Queue(QueueError::NotActive);
    same(
        "the stop of a flush without a link",
        &outcome.stop,
        &refused,
    )?;
    counts("a flush without a link", &outcome, &[])?;
    same("what the gate was asked", &gate.asked, &Vec::new())?;
    let (head, _) = items.split_at(1);
    entries_are(&drain(&mut report), head, |outcome| {
        returned(outcome, ReturnReason::LinkDown)
    })?;

    same("a retry of the queue", &here.tx.retry_queue(queue), &Ok(()))?;
    let cancelled = here.tx.cancel_pending(queue, &mut report);
    same(
        "the items that a cancel returns",
        &cancelled.map(|outcome| (outcome.returned, outcome.more)),
        &Ok((2, false)),
    )?;
    let _ = drain(&mut report);
    let (_, second) = open_queue(&mut here.tx, there.local)?;
    same("the failure of the TX half", &here.tx.failure(), &None)?;
    same("the failure of the RX half", &here.rx.failure(), &None)?;

    cause(harness, Fault::LinkUp)?;
    step("the backend sees that its link is back");
    let began = Instant::now();
    while here.tx.claim_tx(queue, 8).is_err() {
        if began.elapsed() >= here.limit {
            return Err("no claim after the link came back".to_owned());
        }
        here.poll()?;
        std::thread::sleep(Duration::from_millis(1));
    }
    let after = [b"after".to_vec(), b"and once more".to_vec()];
    for (queue, bytes) in [queue, second].into_iter().zip(&after) {
        let _ = send(&mut here.tx, queue, 9, bytes)?;
        same(
            "the stop of a flush after the link came back",
            &flush(&mut here.tx, queue, 1, &mut report),
            &FlushStop::Exposed,
        )?;
        let _ = drain(&mut report);
    }
    only(&mut here, &mut there, &after)?;
    same("the epoch", &here.tx.capabilities().epoch, &epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cable::Cable;

    /// The first endpoint has the last port, or the last but one while the last is
    /// taken. A backend without room for a second one still says why.
    #[test]
    fn a_second_endpoint_opens_beside_the_last_port() -> Done {
        for (first, taken) in [(u16::MAX, None), (u16::MAX - 1, Some(u16::MAX))] {
            let at = |port| EndpointRequest::new(SocketAddr::new(Cable::address(), port));
            let (mut cable, mut other) = Cable::pair(Duration::from_secs(1));
            let _taken = taken
                .map(|port| Opened::new(&mut other, &at(port), 1))
                .transpose()?;
            let one = Opened::new(&mut cable, &at(first), 1)?;
            let two = second(&mut cable, one.local)?;
            let below = first - 1;
            assert_eq!((one.local.port(), two.local.port()), (first, below));

            cable.handle().cause(Fault::NoRoom)?;
            let refused = second(&mut cable, one.local).err();
            let why = format!("no second endpoint: no endpoint: {}", OpenError::NoCapacity);
            assert_eq!(refused, Some(why));
        }
        Ok(())
    }
}
