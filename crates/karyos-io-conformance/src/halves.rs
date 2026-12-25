// SPDX-License-Identifier: Apache-2.0

//! The halves of an endpoint, and its life, without a driver.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use karyos_io::backend::driver::{Backend, EndpointRequest, Progress, RxHalf, Seat, Seats, TxHalf};
use karyos_io::backend::{
    Authority, BackendEpoch, Budget, ClaimError, Commit, CommitError, Exposure, FlushRequest,
    FlushStop, GateDecision, InstanceId, OpenError, PendingCause, QueueError, ReturnReason,
    RouteError, RouteId, RxBackend, RxDatagram, RxDrop, RxHandler, RxStop, SenderGate, SenderToken,
    TX_REPORT_CAPACITY, TxBackend, TxEntry, TxFrame, TxItemOutcome, TxOptions, TxQueueConfig,
    TxQueueId, TxReport, TxTicket,
};

use crate::harness::{Fault, Harness, Need};
use crate::rig::cause;
use crate::step::step;
use crate::suite::{Body, Case};

type Done = Result<(), String>;

/// Datagrams a queue of the suite holds.
const PENDING: u16 = 128;

pub(crate) fn cases<H: Harness>() -> Vec<Case<H>> {
    const DOWN: Need = Need::Fault(Fault::LinkDown);
    const UP: Need = Need::Fault(Fault::LinkUp);
    let case = |name: &str, needs: &[Need], run| Case {
        name: name.to_owned(),
        needs: needs.to_vec(),
        run: Body::Halves(run),
    };
    vec![
        case("halves_have_the_identity_and_the_address", &[], identity),
        case("halves_refuse_bad_claims_and_commits", &[], claims),
        case("halves_return_what_they_did_not_send", &[], returns),
        case("halves_carry_in_order", &[Need::Peer], carry),
        case(
            "halves_expose_what_the_gate_permits",
            &[Need::Peer],
            permits,
        ),
        case("halves_stay_within_their_budgets", &[Need::Peer], budgets),
        case("halves_open_again_after_a_reset", &[Need::Peer], reopens),
        case("halves_wait_for_the_link", &[Need::Peer, DOWN, UP], link),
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
        let (endpoint, seats) = backend
            .open(&request, InstanceId::FIRST)
            .map_err(|error| format!("no endpoint: {error}"))?;
        let local = seats.capabilities.local;
        let (tx, rx) = halves::<B>(seats)?;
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

/// Sends until one datagram arrived, and then until nothing more comes.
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
        let _ = send(&mut from.tx, queue, 0, b"greeting")?;
        let _ = flush(&mut from.tx, queue, 1, &mut report);
        report = TxReport::new();
        let _ = from.tx.cancel_pending(queue, &mut report);
        report = TxReport::new();
        from.poll()?;
        to.poll()?;
        std::thread::sleep(Duration::from_millis(1));
        let _ = to.rx.poll_rx(PLENTY, &mut seen);
    }
    loop {
        std::thread::sleep(Duration::from_millis(5));
        seen.0.clear();
        let _ = to.rx.poll_rx(PLENTY, &mut seen);
        if seen.0.is_empty() {
            break;
        }
    }
    close_queue(&mut from.tx, route, queue)
}

const PLENTY: Budget = Budget::new(256, 1 << 22, 256);

fn open_queue(
    tx: &mut impl TxHalf,
    destination: SocketAddr,
) -> Result<(RouteId, TxQueueId), String> {
    let route = tx
        .add_route(destination)
        .map_err(|error| format!("no route to {destination}: {error}"))?;
    let queue = tx
        .open_queue(TxQueueConfig {
            authority: Authority::FIRST,
            route,
            max_pending: NonZeroU16::new(PENDING).unwrap_or(NonZeroU16::MIN),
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

/// A gate with one answer, which counts how often it was asked.
struct Permit {
    count: u16,
    asked: u32,
}

impl SenderGate for Permit {
    fn check(&mut self, _candidate: &Exposure<'_>) -> GateDecision {
        self.asked = self.asked.saturating_add(1);
        NonZeroU16::new(self.count)
            .map_or(GateDecision::Deny, |count| GateDecision::Permit { count })
    }
}

/// Offers the whole queue to a gate that permits `permit` items.
fn flush(tx: &mut impl TxHalf, queue: TxQueueId, permit: u16, report: &mut TxReport) -> FlushStop {
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MAX,
        max_bytes: u32::MAX,
    };
    let mut gate = Permit {
        count: permit,
        asked: 0,
    };
    tx.flush(request, &mut gate, report).stop
}

fn drain(report: &mut TxReport) -> Vec<TxEntry> {
    std::iter::from_fn(|| report.pop_front()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Arrived {
    bytes: Vec<u8>,
    source: SocketAddr,
    epoch: BackendEpoch,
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

/// Receives until `count` datagrams came.
fn receive<B: Backend>(side: &mut Side<B>, count: usize) -> Result<Vec<Arrived>, String> {
    let mut seen = Seen::default();
    step("datagrams arrive");
    let began = Instant::now();
    while seen.0.len() < count {
        if began.elapsed() >= side.limit {
            let came = seen.0.len();
            return Err(format!(
                "{came} of {count} datagrams within {:?}",
                side.limit
            ));
        }
        side.poll()?;
        let _ = side.rx.poll_rx(PLENTY, &mut seen);
        std::thread::sleep(Duration::from_micros(100));
    }
    Ok(seen.0)
}

/// Every entry is of the item in its place, with one outcome.
fn entries_are(
    entries: &[TxEntry],
    items: &[(TxTicket, u64)],
    outcome: impl Fn(TxItemOutcome) -> bool,
) -> Done {
    let found: Vec<_> = entries
        .iter()
        .map(|entry| (entry.ticket, entry.token.get()))
        .collect();
    same("the items in the report", &found.as_slice(), &items)?;
    match entries.iter().find(|entry| !outcome(entry.outcome)) {
        Some(entry) => Err(format!(
            "an item came back with the wrong outcome: {entry:?}"
        )),
        None => Ok(()),
    }
}

fn identity<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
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
    same("the failure of a new RX half", &side.rx.failure(), &None)?;

    let request = EndpointRequest::new(side.local);
    let instance = InstanceId::new(InstanceId::FIRST.get().saturating_add(1));
    match side.backend.open(&request, instance) {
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

/// Queues `count` items of one byte.
fn queued(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    count: usize,
) -> Result<Vec<(TxTicket, u64)>, String> {
    (1_u64..)
        .take(count)
        .map(|token| Ok((send(tx, queue, token, b"x")?, token)))
        .collect()
}

/// A cancel and a close return every item once and in order, also when one
/// report cannot hold them.
fn returns<H: Harness>(harness: &mut H) -> Done {
    let mut side = here(harness)?;
    let (_, queue) = open_queue(&mut side.tx, side.local)?;
    let tx = &mut side.tx;
    let many = TX_REPORT_CAPACITY.saturating_add(6);
    for closes in [false, true] {
        let items = queued(tx, queue, many)?;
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
        entries_are(&found, &items, |outcome| {
            outcome == TxItemOutcome::Returned { reason }
        })?;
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
    let (mut items, mut wanted) = (Vec::new(), Vec::new());
    let epoch = to.rx.capabilities().epoch;
    for (token, len) in (1_u8..).zip(lengths) {
        let bytes = vec![token; len];
        items.push((
            send(&mut from.tx, queue, token.into(), &bytes)?,
            u64::from(token),
        ));
        wanted.push(Arrived {
            bytes,
            source: from.local,
            epoch,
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
    same("what arrived", &receive(to, items.len())?, &wanted)
}

/// A permit above the offer and a denial expose nothing, and a permit below it
/// exposes the head alone.
fn permits<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let items = queued(&mut here.tx, queue, 3)?;
    let mut report = TxReport::new();
    let broken = FlushStop::GateError {
        permitted: 4,
        offered: 3,
    };
    for (permit, stop) in [(4, broken), (0, FlushStop::GateDenied)] {
        same(
            "the stop of a flush that exposes nothing",
            &flush(&mut here.tx, queue, permit, &mut report),
            &stop,
        )?;
        let cause = PendingCause::GateDenied;
        entries_are(&drain(&mut report), &items, |outcome| {
            outcome == TxItemOutcome::Pending { cause }
        })?;
    }
    std::thread::sleep(Duration::from_millis(5));
    let mut seen = Seen::default();
    let _ = there.rx.poll_rx(PLENTY, &mut seen);
    same("what arrived without a permit", &seen.0.len(), &0)?;

    same(
        "the stop of a flush of the head",
        &flush(&mut here.tx, queue, 1, &mut report),
        &FlushStop::Exposed,
    )?;
    let entries = drain(&mut report);
    let submitted = |entry: &&TxEntry| matches!(entry.outcome, TxItemOutcome::Submitted { .. });
    same(
        "the items that a permit of 1 sent",
        &entries.iter().filter(submitted).count(),
        &1,
    )?;
    receive(&mut there, 1).map(|_| ())
}

fn budgets<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    for token in 1..=3 {
        let _ = send(&mut here.tx, queue, token, &[0; 100])?;
    }
    let mut report = TxReport::new();
    // The bound is inclusive, and what is past it is no candidate.
    for (max_bytes, count, stop, bytes) in [
        (99, 1, FlushStop::HeadExceedsBudget { head_len: 100 }, 0),
        (200, 2, FlushStop::Exposed, 200),
        (299, 1, FlushStop::Exposed, 100),
        (299, 1, FlushStop::QueueEmpty, 0),
    ] {
        let request = FlushRequest {
            queue,
            max_datagrams: NonZeroU16::MAX,
            max_bytes,
        };
        let mut gate = Permit { count, asked: 0 };
        let outcome = here.tx.flush(request, &mut gate, &mut report);
        report = TxReport::new();
        same(
            &format!("a flush within {max_bytes} bytes"),
            &(outcome.stop, outcome.bytes),
            &(stop, bytes),
        )?;
    }
    drop(receive(&mut there, 3)?);

    // The other way: the peer sends, and the backend under test receives.
    let (_, queue) = open_queue(&mut there.tx, here.local)?;
    let _ = queued(&mut there.tx, queue, 8)?;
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
    Ok(())
}

/// A reset returns the items that were not sent, once, and the next epoch
/// works at the same address.
fn reopens<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    let (_, queue) = open_queue(&mut here.tx, there.local)?;
    let items = queued(&mut here.tx, queue, TX_REPORT_CAPACITY.saturating_add(6))?;
    let epoch = here.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
    } = here;
    let request = EndpointRequest::new(local);
    let mut report = TxReport::new();
    same(
        "a reset before the join",
        &backend.reset(&mut endpoint, &mut report).err(),
        &Some(OpenError::HalvesNotJoined),
    )?;
    let backs = (
        <H::Backend as Backend>::TxSeat::close(tx),
        <H::Backend as Backend>::RxSeat::close(rx),
    );
    backend
        .join(&mut endpoint, backs.0, backs.1)
        .map_err(|error| format!("the halves do not join: {error}"))?;
    same(
        "a reopen before the reset",
        &backend.reopen(&mut endpoint, &request).err(),
        &Some(OpenError::ResetIncomplete),
    )?;
    step("the reset ends");
    let (mut found, asked) = (Vec::new(), Instant::now());
    loop {
        poll(&mut backend, began)?;
        let progress = backend
            .reset(&mut endpoint, &mut report)
            .map_err(|error| format!("the reset fails: {error}"))?;
        found.extend(drain(&mut report));
        match progress {
            Progress::Done => break,
            Progress::More => {}
            Progress::NotYet => std::thread::sleep(Duration::from_millis(1)),
        }
        if asked.elapsed() >= limit {
            return Err(format!("the reset is not done within {limit:?}"));
        }
    }
    entries_are(&found, &items, |outcome| {
        outcome
            == TxItemOutcome::Returned {
                reason: ReturnReason::Reset,
            }
    })?;

    let seats = backend
        .reopen(&mut endpoint, &request)
        .map_err(|error| format!("the endpoint does not open again: {error}"))?;
    let next = epoch
        .next()
        .map_err(|error| format!("no next epoch: {error}"))?;
    let capabilities = seats.capabilities;
    same("the next epoch", &capabilities.epoch, &next)?;
    same("the address after the reset", &capabilities.local, &local)?;
    let (mut tx, rx) = halves::<H::Backend>(seats)?;
    same(
        "a claim on a queue of the old epoch",
        &tx.claim_tx(queue, 8).err(),
        &Some(ClaimError::UnknownQueue),
    )?;
    let mut here = Side {
        tx,
        rx,
        endpoint,
        backend,
        local,
        began,
        limit,
    };
    greet(&mut here, &mut there).map_err(|error| format!("after the reset: {error}"))?;
    greet(&mut there, &mut here).map_err(|error| format!("after the reset: {error}"))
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
    let mut gate = Permit { count: 1, asked: 0 };
    let mut report = TxReport::new();
    let stop = here.tx.flush(request, &mut gate, &mut report).stop;
    let refused = FlushStop::Queue(QueueError::NotActive);
    same("the stop of a flush without a link", &stop, &refused)?;
    same("how often the gate was asked", &gate.asked, &0)?;
    let head: Vec<_> = items.iter().copied().take(1).collect();
    let reason = ReturnReason::LinkDown;
    entries_are(&drain(&mut report), &head, |outcome| {
        outcome == TxItemOutcome::Returned { reason }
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
    for queue in [queue, second] {
        let _ = send(&mut here.tx, queue, 9, b"after")?;
        same(
            "the stop of a flush after the link came back",
            &flush(&mut here.tx, queue, 1, &mut report),
            &FlushStop::Exposed,
        )?;
        let _ = drain(&mut report);
    }
    drop(receive(&mut there, 2)?);
    same("the epoch", &here.tx.capabilities().epoch, &epoch)
}
