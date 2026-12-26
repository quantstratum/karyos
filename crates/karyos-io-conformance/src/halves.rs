// SPDX-License-Identifier: Apache-2.0

//! The halves of an endpoint, and its life, without a driver.

use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::{
    Backend, EndpointRequest, Progress, RxBack, RxHalf, Seat, Seats, TxBack, TxHalf,
};
use karyos_io::backend::{
    Authority, BackendEpoch, Budget, CancelOutcome, ClaimError, Commit, CommitError, Exposure,
    FlushRequest, FlushStop, GateDecision, InstanceId, OpenError, PendingCause, QueueError,
    ReturnReason, RouteError, RouteId, RxBackend, RxDatagram, RxDrop, RxHandler, RxStop,
    SenderGate, SenderToken, TX_REPORT_CAPACITY, TxBackend, TxEntry, TxFrame, TxItemOutcome,
    TxOptions, TxQueueConfig, TxQueueId, TxReport, TxTicket,
};

use crate::harness::{Fault, Harness, Need};
use crate::rig::cause;
use crate::step::step;
use crate::suite::{Body, Case};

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
    vec![
        case("halves_have_the_identity_and_the_address", &[], identity),
        case("halves_refuse_an_address_in_use", &[TWO], in_use),
        case("halves_refuse_bad_claims_and_commits", &[], claims),
        case("halves_return_what_they_did_not_send", &[], returns),
        case("halves_carry_in_order", &[PEER], carry),
        case("halves_expose_what_the_gate_permits", &[PEER], permits),
        case("halves_stay_within_their_budgets", &[PEER], budgets),
        case("halves_do_not_send_what_came_back", &[PEER], came_back),
        case("halves_open_again_after_a_reset", &[PEER], reopens),
        case("halves_wait_for_their_memory", &[HELD, BACK], memory),
        case(
            "halves_open_again_without_room_for_another",
            &[Need::Fault(Fault::NoRoom)],
            keeps_its_share,
        ),
        case("halves_return_what_a_retirement_finds", &[], retires),
        case(
            "halves_do_not_send_what_a_retirement_returned",
            &[PEER],
            retired_for_good,
        ),
        case(
            "halves_go_on_while_another_endpoint_ends",
            &[PEER, TWO],
            others_go_on,
        ),
        case("halves_join_only_their_own_endpoint", &[TWO], joins),
        case("halves_outlive_their_endpoint", &[], outlives),
        case("seats_outlive_the_backend", &[], seats_outlive),
        case("halves_wait_for_the_link", &[PEER, DOWN, UP], link),
    ]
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
}

impl<B: Backend> Side<B> {
    fn new(mut backend: B, address: IpAddr, limit: Duration) -> Result<Self, String> {
        let request = EndpointRequest::new(SocketAddr::new(address, 0));
        let Opened {
            endpoint,
            tx,
            rx,
            local,
        } = Opened::new(&mut backend, &request, 1)?;
        let mut side = Self {
            tx,
            rx,
            endpoint,
            backend,
            local,
            began: Instant::now(),
            limit,
        };
        side.poll()?;
        Ok(side)
    }

    /// What the conductor does in each cycle.
    fn poll(&mut self) -> Done {
        poll(&mut self.backend, self.began)
    }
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
        let (endpoint, seats) = backend
            .open(request, identity_of(instance))
            .map_err(|error| format!("no endpoint: {error}"))?;
        let local = seats.capabilities.local;
        let (tx, rx) = halves::<B>(seats)?;
        Ok(Self {
            tx,
            rx,
            endpoint,
            local,
        })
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
    let mut here = here(harness)?;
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
    let mut seen = Seen::default();
    step("the first datagram arrives");
    let began = Instant::now();
    while seen.0.is_empty() {
        if began.elapsed() >= from.limit {
            return Err(format!("no datagram arrives within {:?}", from.limit));
        }
        let _ = send(&mut from.tx, queue, 0, GREETING)?;
        let _ = flush(&mut from.tx, queue, 1, &mut report);
        report = TxReport::new();
        let _ = from.tx.cancel_pending(queue, &mut report);
        report = TxReport::new();
        from.poll()?;
        to.poll()?;
        std::thread::sleep(Duration::from_millis(1));
        let _ = to.rx.poll_rx(PLENTY, &mut seen);
    }
    close_queue(&mut from.tx, route, queue)?;
    seen.0.extend(before_the_last(from, to)?);
    let epoch = to.rx.capabilities().epoch;
    match seen.0.iter().find(|came| {
        (came.bytes.as_slice(), came.source, came.epoch) != (GREETING, from.local, epoch)
    }) {
        Some(came) => Err(format!("something else than a greeting arrived: {came:?}")),
        None => Ok(()),
    }
}

const GREETING: &[u8] = b"greeting";

/// What arrives before a last datagram, which this sends now.
fn before_the_last<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
) -> Result<Vec<Arrived>, String> {
    let (route, queue) = open_queue_of(&mut from.tx, to.local, 1)?;
    let _ = send(&mut from.tx, queue, u64::MAX, LAST)?;
    same(
        "the stop of the last flush",
        &flush(&mut from.tx, queue, 1, &mut TxReport::new()),
        &FlushStop::Exposed,
    )?;
    close_queue(&mut from.tx, route, queue)?;
    let mut seen = Seen::default();
    step("the last datagram arrives");
    let began = Instant::now();
    loop {
        from.poll()?;
        to.poll()?;
        let _ = to.rx.poll_rx(PLENTY, &mut seen);
        if let Some(at) = seen.0.iter().position(|came| came.bytes == LAST) {
            let after = seen.0.split_off(at);
            same("the datagrams from the last one on", &after.len(), &1)?;
            return Ok(seen.0);
        }
        if began.elapsed() >= to.limit {
            return Err(format!(
                "the last datagram did not arrive within {:?}, after {} others",
                to.limit,
                seen.0.len()
            ));
        }
        std::thread::sleep(Duration::from_micros(100));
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
        .open_queue(TxQueueConfig {
            authority: authority(),
            route,
            max_pending: NonZeroU16::new(pending).unwrap_or(NonZeroU16::MIN),
            etf: None,
        })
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
    let mut frame = tx
        .claim_tx(queue, bytes.len())
        .map_err(|error| format!("the claim for item {token} is refused: {error}"))?;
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
    ask(tx, queue, &mut Permit::new(permit), report)
}

/// [`flush`] with the gate, which then knows what it was asked.
fn ask(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    gate: &mut Permit,
    report: &mut TxReport,
) -> FlushStop {
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MAX,
        max_bytes: u32::MAX,
    };
    tx.flush(request, gate, report).stop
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
    let mut report = TxReport::new();
    while tx
        .close_queue(queue, &mut report)
        .map_err(|error| format!("the queue does not close: {error}"))?
        .more
    {
        let _ = drain(&mut report);
    }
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

/// A cancel and a close return every item once and in order, also when one
/// report cannot hold them.
fn returns<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let (_, queue) = open_queue(&mut side.tx, side.local)?;
    let tx = &mut side.tx;
    for closes in [false, true] {
        let items = queued(tx, queue, MANY)?;
        let (mut found, mut report) = (Vec::new(), TxReport::new());
        loop {
            let outcome = if closes {
                tx.close_queue(queue, &mut report)
            } else {
                tx.cancel_pending(queue, &mut report)
            }
            .map_err(|error| format!("the items do not come back: {error}"))?;
            let entries = drain(&mut report);
            same(
                "the count of returned items",
                &usize::from(outcome.returned),
                &entries.len(),
            )?;
            found.extend(entries);
            if !outcome.more {
                break;
            }
            holds(
                "an empty report says that more follows",
                outcome.returned > 0,
            )?;
        }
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
        same(
            &format!("the stop of a flush with a permit of {permit} for 3"),
            &ask(&mut here.tx, queue, &mut gate, &mut report),
            &stop,
        )?;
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
    let wanted = [1_u8, 2, 3, 4].map(|token| vec![token; 100]);
    for (token, bytes) in (1..).zip(&wanted) {
        let _ = send(&mut here.tx, queue, token, bytes)?;
    }
    let mut report = TxReport::new();
    // The bound is inclusive, and what is past it is no candidate.
    let head = FlushStop::HeadExceedsBudget { head_len: 100 };
    for (max_datagrams, max_bytes, offered, stop, bytes) in [
        (u16::MAX, 99, 0, head, 0),
        (1, 1_000, 1, FlushStop::Exposed, 100),
        (u16::MAX, 200, 2, FlushStop::Exposed, 200),
        (u16::MAX, 299, 1, FlushStop::Exposed, 100),
        (u16::MAX, 299, 0, FlushStop::QueueEmpty, 0),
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
            &(asked.sum(), outcome.stop, outcome.bytes),
            &(usize::from(offered), stop, bytes),
        )?;
        same(
            &format!("the counts of {what}"),
            &(
                outcome.submitted,
                outcome.spent.datagrams,
                outcome.spent.bytes,
            ),
            &(offered, u32::from(offered), u64::from(bytes)),
        )?;
    }
    only(&mut here, &mut there, &wanted)?;

    // The other way: the peer sends, and the backend under test receives.
    let (_, queue) = open_queue(&mut there.tx, here.local)?;
    let items = queued(&mut there.tx, queue, 8)?;
    let _ = flush(&mut there.tx, queue, 8, &mut report);
    let longest = u64::from(here.rx.max_datagram());
    let mut seen = Seen::default();
    let short = Budget::new(8, longest.saturating_sub(1), 8);
    let outcome = here.rx.poll_rx(short, &mut seen);
    same(
        "a poll without room for the longest datagram",
        &(outcome.stop, outcome.delivered),
        &(RxStop::Budget, 0),
    )?;
    step("datagrams arrive at the backend under test");
    let began = Instant::now();
    while seen.0.len() < 8 {
        if began.elapsed() >= here.limit {
            return Err(format!("{} of 8 datagrams arrived", seen.0.len()));
        }
        here.poll()?;
        for budget in [Budget::new(2, 1 << 20, 8), Budget::new(8, 1 << 20, 1)] {
            let before = seen.0.len();
            let outcome = here.rx.poll_rx(budget, &mut seen);
            let lent = seen.0.len().saturating_sub(before);
            same(
                "the count of a poll",
                &usize::try_from(outcome.delivered).unwrap_or(usize::MAX),
                &lent,
            )?;
            let spent = outcome.spent;
            holds(
                "a poll went past its budget",
                spent.datagrams <= budget.datagrams()
                    && spent.ops <= budget.ops()
                    && spent.bytes <= budget.bytes()
                    && outcome.delivered <= budget.datagrams(),
            )?;
        }
    }
    let came: Vec<_> = seen.0.into_iter().map(|came| came.bytes).collect();
    same("what arrived in these polls", &came, &bytes_of(&items))?;
    only(&mut there, &mut here, &[])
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
    local: SocketAddr,
    epoch: BackendEpoch,
) -> Result<(TxOf<B>, RxOf<B>), String> {
    let seats = backend
        .reopen(endpoint, &EndpointRequest::new(local))
        .map_err(|error| format!("the endpoint does not open again: {error}"))?;
    let next = epoch
        .next()
        .map_err(|error| format!("no next epoch: {error}"))?;
    same("the next epoch", &seats.capabilities.epoch, &next)?;
    same(
        "the address after the reset",
        &seats.capabilities.local,
        &local,
    )?;
    halves::<B>(seats)
}

/// Resets the endpoint of `side`, whose reset returns `items`, and opens it
/// again.
fn turned<B: Backend>(side: Side<B>, items: &[Item]) -> Result<Side<B>, String> {
    let epoch = side.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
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
    entries_are(&found, items, |outcome| {
        returned(outcome, ReturnReason::Reset)
    })?;
    let (tx, rx) = next_epoch(&mut backend, &mut endpoint, local, epoch)?;
    Ok(Side {
        tx,
        rx,
        endpoint,
        backend,
        local,
        began,
        limit,
    })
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
        here = turned(here, &items)?;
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
    next_epoch(&mut backend, &mut endpoint, local, epoch).map(|_| ())
}

/// Opens an endpoint at `local`, where an older one has just ended.
fn opens_again<B: Backend>(
    backend: &mut B,
    local: SocketAddr,
    instance: u32,
    (began, limit): (Instant, Duration),
) -> Result<Opened<B>, String> {
    step("the address of an endpoint that is gone opens again");
    let (request, asked) = (EndpointRequest::new(local), Instant::now());
    loop {
        poll(backend, began)?;
        match Opened::new(backend, &request, instance) {
            Ok(opened) => return Ok(opened),
            Err(error) if asked.elapsed() >= limit => {
                return Err(format!("the address of an endpoint that is gone: {error}"));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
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

/// A retirement returns the items that were not sent, as a reset does, and then
/// the address is free.
fn retires<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let to = side.local;
    retired(&mut side.tx, to).and_then(|items| ended(side, &items).map(|_| ()))
}

/// What a retirement returned never leaves: a new endpoint at the same address
/// sends the last datagram.
fn retired_for_good<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let items = retired(&mut here.tx, there.local)?;
    let mut here = ended(here, &items)?;
    only(&mut here, &mut there, &[])
}

/// More items than one report can hold, in a queue to `destination`, for a
/// retirement to find.
fn retired(tx: &mut impl TxHalf, destination: SocketAddr) -> Result<Vec<Item>, String> {
    let (_, queue) = open_queue(tx, destination)?;
    queued(tx, queue, MANY)
}

/// Retires the endpoint of `side`, whose retirement returns `items`, and opens a
/// new one at its address.
fn ended<B: Backend>(side: Side<B>, items: &[Item]) -> Result<Side<B>, String> {
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
    } = side;
    let backs = (B::TxSeat::close(tx), B::RxSeat::close(rx));
    join(&mut backend, &mut endpoint, backs)?;
    let found = steps(&mut backend, (began, limit), false, |backend, report| {
        backend.retire(&mut endpoint, report)
    })?;
    entries_are(&found, items, |outcome| {
        returned(outcome, ReturnReason::Reset)
    })?;
    drop(endpoint);
    let Opened {
        endpoint,
        tx,
        rx,
        local,
    } = opens_again(&mut backend, local, 2, (began, limit))?;
    Ok(Side {
        tx,
        rx,
        endpoint,
        backend,
        local,
        began,
        limit,
    })
}

/// A second endpoint beside the one at `local`. Its port is named, as for the
/// second endpoint of the cases with a driver.
fn second<B: Backend>(backend: &mut B, local: SocketAddr) -> Result<Opened<B>, String> {
    let mut refused = "no port is left above the first one".to_owned();
    (local.port()..=u16::MAX)
        .skip(1)
        .take(64)
        .find_map(|port| {
            let request = EndpointRequest::new(SocketAddr::new(local.ip(), port));
            Opened::new(backend, &request, 2)
                .map_err(|error| refused = error)
                .ok()
        })
        .ok_or_else(|| format!("no second endpoint: {refused}"))
}

/// An endpoint sends and receives as before while another one of its backend is
/// joined, reset, open again and retired, and after that one is gone. What waited
/// in its queue meanwhile leaves too.
fn others_go_on<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let (_, back) = open_queue(&mut there.tx, here.local)?;
    let mut waiting = queued(&mut here.tx, queue, 3)?;
    let mut goes_on = |here: &mut Side<H::Backend>, when: &str| {
        let failed = |error| format!("the other endpoint {when}: {error}");
        sends(here, &mut there, queue, &waiting).map_err(failed)?;
        let items = queued(&mut there.tx, back, 3)?;
        sends(&mut there, here, back, &items).map_err(failed)?;
        waiting = queued(&mut here.tx, queue, 3)?;
        Ok::<_, String>(())
    };

    let other = second(&mut here.backend, here.local)?;
    let (local, epoch) = (other.local, other.tx.capabilities().epoch);
    let time = (here.began, here.limit);
    goes_on(&mut here, "is open")?;
    let (mut endpoint, backs) = other.close();
    join(&mut here.backend, &mut endpoint, backs)?;
    goes_on(&mut here, "is joined")?;
    let _ = steps(&mut here.backend, time, false, |backend, report| {
        backend.reset(&mut endpoint, report)
    })?;
    goes_on(&mut here, "is reset")?;
    let (tx, rx) = next_epoch(&mut here.backend, &mut endpoint, local, epoch)?;
    goes_on(&mut here, "is open again")?;
    let backs = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    join(&mut here.backend, &mut endpoint, backs)?;
    let _ = steps(&mut here.backend, time, false, |backend, report| {
        backend.retire(&mut endpoint, report)
    })?;
    goes_on(&mut here, "is retired")?;
    drop(endpoint);
    goes_on(&mut here, "is gone")
}

/// Sends the `items` of `queue`, and just these arrive.
fn sends<S: Backend, R: Backend>(
    from: &mut Side<S>,
    to: &mut Side<R>,
    queue: TxQueueId,
    items: &[Item],
) -> Done {
    let permit = u16::try_from(items.len()).unwrap_or(u16::MAX);
    let mut report = TxReport::new();
    same(
        "the stop of a flush",
        &flush(&mut from.tx, queue, permit, &mut report),
        &FlushStop::Exposed,
    )?;
    entries_are(&drain(&mut report), items, |outcome| {
        matches!(outcome, TxItemOutcome::Submitted { .. })
    })?;
    only(from, to, &bytes_of(items))
}

/// The halves of two endpoints do not join, whichever of the two is the foreign
/// one, and the backend goes on. Halves of an older epoch cannot come here: an
/// endpoint opens again only after its own have joined.
fn joins<H: Harness>(harness: &mut H) -> Done {
    let side = here(harness)?;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
    } = side;
    let (other, (other_tx, other_rx)) = second(&mut backend, local)?.close();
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
    opens_again(&mut backend, local, 3, (began, limit)).map(|_| ())
}

/// The driver can drop an endpoint while its halves are out, or its seats. Its
/// address does not open again meanwhile, unless the old seats no longer open.
/// Each half is once the last one.
fn outlives<H: Harness>(harness: &mut H) -> Done {
    let Side {
        tx,
        rx,
        endpoint,
        mut backend,
        local,
        began,
        limit,
    } = here(harness)?;
    let request = EndpointRequest::new(local);
    let mut instances = 2..;
    let mut next = || instances.next().unwrap_or(u32::MAX);
    drop(endpoint);
    let (mut tx, mut rx) = (tx, rx);
    for last in [AgentKind::Sender, AgentKind::Receiver] {
        keeps_its_address(&mut backend, local, (Some(tx), Some(rx)), last, &mut next)
            .map_err(|error| format!("halves of a dropped endpoint: {error}"))?;
        let opened = opens_again(&mut backend, local, next(), (began, limit))?;
        (tx, rx) = (opened.tx, opened.rx);
        drop(opened.endpoint);
    }
    drop((
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    ));

    for last in [AgentKind::Sender, AgentKind::Receiver] {
        step("the address opens again for an endpoint whose seats open late");
        let asked = Instant::now();
        let (endpoint, seats) = loop {
            poll(&mut backend, began)?;
            match backend.open(&request, identity_of(next())) {
                Ok(opened) => break opened,
                Err(error) if asked.elapsed() >= limit => {
                    return Err(format!("the address of dropped halves: {error}"));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        };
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
    opens_again(&mut backend, local, next(), (began, limit)).map(|_| ())
}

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
    let stop = here.tx.flush(request, &mut gate, &mut report).stop;
    let refused = FlushStop::Queue(QueueError::NotActive);
    same("the stop of a flush without a link", &stop, &refused)?;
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
