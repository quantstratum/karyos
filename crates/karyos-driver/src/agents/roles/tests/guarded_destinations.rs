// SPDX-License-Identifier: Apache-2.0

//! A guarded publication over several destinations (ADR-0151, sections 1, 4
//! and 6; karyos#1702): one gate for everything that leaves the sender.
//!
//! The production sender role runs over a scripted socket that records each
//! datagram and where it goes. Its hook ends the guard at a chosen frame, so
//! the end always falls between two frames of one cycle. Each such test runs
//! twice: the guard's word is closed, or the lease of a managed guard passes
//! its cutoff with the word still open. A first run without an end shows what
//! would have left.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::cell::Cell;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};

use karyos_io::backend::{BackendEpoch, InstanceId, TxReport};
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsRx};
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::network::{
    ChallengeBlock, Control, Datagram, LaneStatus, Lanes, Nak, NakRange, Receiver, SetupAnswer,
    StatusMessage, classify,
};
use karyos_sys::applied_epoch::{AppliedEpoch, CopiedRows, MembershipRow, ProvenRun};
use karyos_sys::frame::{Lane, Word0};
use karyos_sys::guard_lease::{LeaseCell, LeaseState};
use karyos_sys::log_buffer::AppendOptions;
use karyos_sys::rate_limit::{Rate, RatePolicy};
use karyos_sys::submission_frontier::{Final, SubmissionFrontier};
use karyos_sys::sync::Ordering;

use super::super::super::data::testing::TestLog;
use super::super::super::data::{DestinationChange, GuardSpec};
use super::super::super::ended::EndedBefore;
use super::super::super::{AgentCommand, AgentConfig, AgentEvent, EndpointId, Half};
use super::{FRAME, Halves, alias, identity, loopback, publication};
use crate::agents::test_backend::Os;
use crate::guard_gate::GuardGate;
use crate::membership::{PublicationRoles, Strategy};

const ENDPOINT: EndpointId = EndpointId(1);
/// The lease's cutoff, on [`lease_clock`]. The time of the cycles stays below.
const CUTOFF: u64 = 1_000 * SECOND;
const SECOND: u64 = 1_000_000_000;

std::thread_local! {
    static CLOCK: Cell<u64> = const { Cell::new(0) };
}

mod apart;
mod ended;
mod proof;

fn lease_clock() -> u64 {
    CLOCK.with(Cell::get)
}

fn a() -> SocketAddr {
    "10.0.0.9:5000".parse().unwrap()
}

fn b() -> SocketAddr {
    "10.0.0.10:5000".parse().unwrap()
}

fn c() -> SocketAddr {
    "10.0.0.11:5000".parse().unwrap()
}

/// The receiver at `address`, another one at each.
fn receiver(address: SocketAddr) -> Receiver {
    let id = if address == a() {
        1
    } else if address == b() {
        2
    } else {
        3
    };
    Receiver {
        receiver_boot_id: [70 + id, 8],
        receiver_id: id,
    }
}

/// What a frame on the wire is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Data,
    Heartbeat,
    Eos,
    Announce,
    Answer,
    Err,
    PathHeartbeat,
    Other,
}

fn kind(bytes: &[u8]) -> Kind {
    match classify(bytes) {
        Ok(Datagram::DataBatch(_)) => Kind::Data,
        Ok(Datagram::Heartbeat(_)) => {
            let word = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            if Word0::unpack(word).unwrap().flags().eos() {
                Kind::Eos
            } else {
                Kind::Heartbeat
            }
        }
        Ok(Datagram::Control(Control::SetupAnnounce(_))) => Kind::Announce,
        Ok(Datagram::Control(Control::SetupAnswer(_))) => Kind::Answer,
        Ok(Datagram::Control(Control::NakReply(_))) => Kind::Err,
        Ok(Datagram::Control(Control::PathHeartbeat(_))) => Kind::PathHeartbeat,
        _ => Kind::Other,
    }
}

/// How the guard ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Its word closes.
    Close,
    /// Its lease passes the cutoff; the word stays open.
    Lease,
}

const ENDS: [Option<End>; 3] = [None, Some(End::Close), Some(End::Lease)];

/// The record of a message, as the outcome walker decides it.
#[derive(Debug, PartialEq, Eq)]
enum Record {
    Undecided,
    Submitted,
    Unknown,
    Aborted,
}

type Wire = Arc<Mutex<Vec<(SocketAddr, Kind)>>>;

/// What a [`Fan`] is built with.
#[derive(Clone, Copy)]
struct Shape<'a> {
    reliable: bool,
    rate: Option<RatePolicy>,
    /// None: one path, to A.
    destinations: &'a [SocketAddr],
    required: &'a [SocketAddr],
    strategy: Strategy,
    control_routes: usize,
    /// Receivers register with it, and one has room.
    registers: bool,
}

impl Default for Shape<'_> {
    fn default() -> Self {
        Self {
            reliable: false,
            rate: None,
            destinations: &[],
            required: &[],
            strategy: Strategy::Min,
            control_routes: AgentConfig::default().control_routes,
            registers: false,
        }
    }
}

struct Fan {
    sender: super::super::SenderRole,
    role: super::super::ReceiverRole,
    halves: Halves,
    rx: Option<SocketsRx<ScriptedSocket>>,
    config: SocketsConfig,
    socket: ScriptedSocket,
    wire: Wire,
    /// The guard ends when this many more frames of the kind were handed to
    /// the socket.
    end: Arc<Mutex<Option<(End, Kind, usize)>>>,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<AppliedEpoch>,
    frontier: Arc<SubmissionFrontier>,
    log: TestLog,
    now: u64,
}

fn rate(burst: u64) -> RatePolicy {
    // One token for each microsecond; a cycle here takes a nanosecond.
    RatePolicy {
        messages: Rate {
            per_second: 1_000_000,
            burst,
        },
        bytes: None,
    }
}

impl Fan {
    /// A publication over A and B, reliable or not, guarded by an open epoch 2
    /// under a lease that admits, with room for three destinations.
    fn new(reliable: bool, rate: Option<RatePolicy>) -> Self {
        Self::of(Shape {
            reliable,
            rate,
            destinations: &[a(), b()],
            ..Shape::default()
        })
    }

    fn of(shape: Shape<'_>) -> Self {
        let config = AgentConfig {
            control_routes: shape.control_routes,
            ..AgentConfig::default()
        };
        let (mut sender, role) = super::super::roles(&config).unwrap();
        CLOCK.with(|clock| clock.set(0));
        // The bucket starts at the first cycle's time, not the host's.
        sender.set_clock(|| 0);
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let lease = Arc::new(LeaseCell::new());
        lease.write(&word.words()[0], |_, state| {
            let state = LeaseState {
                cutoff: Some(CUTOFF),
                latched: false,
                ..state
            };
            (state, ())
        });
        let frontier = Arc::new(SubmissionFrontier::new());
        let (mut outbound, log) = super::super::super::data::testing::outbound(
            ENDPOINT,
            alias(),
            a(),
            publication(ENDPOINT).term,
            1,
            shape.reliable,
        );
        if !shape.destinations.is_empty() {
            outbound
                .set_destinations(3, shape.destinations, shape.required, Some(true))
                .unwrap();
        }
        if shape.registers {
            outbound.set_registration(1, apart::anybody()).unwrap();
        }
        let cell = outbound
            .destinations_cell()
            .unwrap_or_else(|| Arc::new(AppliedEpoch::new()));
        let roles = PublicationRoles {
            strategy: shape.strategy,
            required: Vec::new(),
            tags: Vec::new(),
        };
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(8).unwrap());
        let added = sender.command(AgentCommand::<Os>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: publication(ENDPOINT),
            outbound,
            guard: Some(GuardSpec {
                lease: Some(lease),
                handoff_bound: SECOND,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: shape.rate,
                reserve: None,
                policy: None,
                frontier: Arc::clone(&frontier),
            }),
            roles: Some(Box::new(roles)),
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        sender.publications[0].set_guard_lease_clock(lease_clock);

        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let wire: Wire = Arc::default();
        let end: Arc<Mutex<Option<(End, Kind, usize)>>> = Arc::default();
        let (seen, ends, closing) = (Arc::clone(&wire), Arc::clone(&end), Arc::clone(&word));
        observer.set_send_hook(Box::new(move |route, datagrams| {
            for datagram in datagrams {
                let kind = kind(datagram);
                let mut seen = seen.lock().unwrap();
                if seen.len() < seen.capacity() {
                    seen.push((route.address(), kind));
                }
                let mut ends = ends.lock().unwrap();
                if let Some((end, wanted, left)) = ends.as_mut()
                    && *wanted == kind
                {
                    *left -= 1;
                    if *left == 0 {
                        match end {
                            End::Close => {
                                let _ = karyos_sys::guard::close(&closing.words()[0]).unwrap();
                            }
                            End::Lease => CLOCK.with(|clock| clock.set(CUTOFF)),
                        }
                        *ends = None;
                    }
                }
            }
        }));
        wire.lock().unwrap().reserve(1_024);
        let mut config = loopback();
        config.max_batch = NonZeroU16::MIN;
        let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, socket).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        Self {
            sender,
            role,
            halves: vec![(ENDPOINT, Half::tx(tx))],
            rx: Some(rx),
            config,
            socket: observer,
            wire,
            end,
            word,
            cell,
            frontier,
            log,
            now: 0,
        }
    }

    /// [`Fan::new`] with a live receiver at A and at B, both found live by a
    /// first cycle, which still announced to them.
    fn live(reliable: bool, rate: Option<RatePolicy>) -> Self {
        let mut fan = Self::new(reliable, rate);
        fan.join(a());
        fan.join(b());
        fan.accept(2);
        fan.duty();
        assert_eq!(fan.count(Kind::Announce), 2);
        fan
    }

    /// The receiver at `address` answers and sends its first status message.
    fn join(&mut self, address: SocketAddr) {
        self.join_with(address, 32_768);
    }

    /// [`Fan::join`] with a receive window of `window` bytes.
    fn join_with(&mut self, address: SocketAddr, window: u32) {
        self.bind(address);
        self.status(address, 0, u64::from(window));
    }

    /// The receiver at `address` answers the announcement.
    fn bind(&mut self, address: SocketAddr) {
        let receiver = receiver(address);
        let answer = SetupAnswer {
            alias: alias(),
            identity: identity(),
            term: publication(ENDPOINT).term,
            challenge: ChallengeBlock {
                receiver_boot_id: receiver.receiver_boot_id,
                nonce: [9, 9],
            },
            joins: Lanes::new(&[0]).unwrap(),
        };
        self.sender.bind(ENDPOINT, address, &answer, None, self.now);
    }

    fn append(&mut self, messages: usize) {
        for _ in 0..messages {
            self.append_of(1000);
        }
    }

    fn append_of(&mut self, length: usize) {
        let _ = self.log.publications[0]
            .append(&vec![7; length], AppendOptions::default())
            .unwrap();
    }

    /// The socket takes the next `count` datagrams. With none left it would
    /// block.
    fn accept(&self, count: usize) {
        for _ in 0..count {
            self.socket.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
    }

    /// The next datagram is reported with an unknown exposure.
    fn unknown(&self) {
        self.socket.push_send(SendResult::OutOfAbi { proven: 0 });
    }

    fn duty(&mut self) {
        self.now += 1;
        let _ = self.sender.duty(&mut self.halves, self.now).unwrap();
    }

    /// The frames handed to the socket since the last call.
    fn sent(&self) -> Vec<(SocketAddr, Kind)> {
        self.wire.lock().unwrap().drain(..).collect()
    }

    /// How many frames of `kind` were, of those since the last call.
    fn count(&self, kind: Kind) -> usize {
        self.sent().iter().filter(|(_, sent)| *sent == kind).count()
    }

    /// The guard ends as soon as `after` frames of `kind` left; `None` never.
    fn end_after(&self, end: Option<End>, kind: Kind, after: usize) {
        *self.end.lock().unwrap() = end.map(|end| (end, kind, after));
    }

    fn close(&self) {
        let _ = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
    }

    /// The applied epoch and the work in flight of the acknowledgement.
    fn applied(&self) -> (u64, u64) {
        let applied = self.cell.try_read().unwrap();
        (applied.epoch, applied.in_flight)
    }

    /// The rows of the acknowledgement, and how many are gone.
    fn rows(&self) -> (Vec<MembershipRow>, u64) {
        let mut rows = CopiedRows::with_room_for(&self.cell);
        let (_, gone) = self.cell.try_read_rows(&mut rows).unwrap();
        (rows.rows().collect(), gone)
    }

    /// The only row of `address`.
    fn row(&self, address: SocketAddr) -> MembershipRow {
        let (rows, _) = self.rows();
        let mut own = rows.iter().filter(|row| row.address == address);
        let row = *own.next().unwrap();
        assert!(own.next().is_none(), "{rows:?}");
        row
    }

    /// The receiver at `address` has everything below `consumption`.
    fn status(&mut self, address: SocketAddr, consumption: u64, window: u64) {
        let status = StatusMessage {
            alias: alias(),
            identity: identity(),
            receiver: receiver(address),
            group_tag: 0,
            lanes: Lanes::new(&[LaneStatus {
                consumption,
                window: u32::try_from(window).unwrap(),
            }])
            .unwrap(),
        };
        self.now += 1;
        let _ = self.sender.status(ENDPOINT, address, &status, self.now);
    }

    /// The record of the message at `position`, one frame of [`FRAME`] bytes.
    fn record(&self, position: u64) -> Record {
        self.record_of(position, position + FRAME)
    }

    /// The record of the message from `position` to `end`.
    fn record_of(&self, position: u64, end: u64) -> Record {
        let (state, at) = self.frontier.read(Lane::ZERO);
        if end <= at.resolved {
            return if position < at.unknown_hi {
                Record::Unknown
            } else {
                Record::Submitted
            };
        }
        match state {
            Final::Open => Record::Undecided,
            Final::Finished { .. } if end <= at.sent_hi => Record::Unknown,
            Final::Finished { .. } => Record::Aborted,
            Final::Superseded { .. } => panic!("no driver ended it"),
        }
    }

    fn tokens(&self) -> u64 {
        self.gate().message_tokens().unwrap()
    }

    fn gate(&self) -> &GuardGate {
        self.sender.publications[0].guard_gate().unwrap()
    }

    fn destinations(&self) -> Vec<SocketAddr> {
        let destinations = self.sender.publications[0].destinations().unwrap();
        destinations.collect()
    }

    /// A NAK of the receiver at `source`.
    fn nak(&self, source: SocketAddr, start: u64, length: u64) {
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: receiver(source),
            range: NakRange {
                lane: Lane::ZERO,
                length: u32::try_from(length).unwrap(),
                start,
            },
        };
        self.role
            .to_sender
            .try_post(super::super::ControlItem::Incoming {
                endpoint: ENDPOINT,
                source,
                control: Control::Nak(nak),
                seen: 0,
            })
            .unwrap();
    }

    fn change(&mut self, destination: SocketAddr, add: bool) -> DestinationChange {
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(8).unwrap());
        let answered = self.sender.command(AgentCommand::<Os>::ChangeDestination {
            reply: replies.reserve().unwrap(),
            endpoint: ENDPOINT,
            alias: alias(),
            registration: identity().registration_id,
            destination,
            add,
        });
        match answered {
            Some((_, AgentEvent::DestinationChanged { outcome, .. })) => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// Removes `destination` and reports it, which retires it.
    fn remove(&mut self, destination: SocketAddr) {
        assert_eq!(self.change(destination, false), DestinationChange::Removed);
        self.sender.report_removals(|_: AgentEvent<Os>| true);
    }

    /// [`Fan::reset`], and the endpoint comes back at another local address, so
    /// the session is no longer established.
    fn reset_elsewhere(&mut self) {
        self.config.local = SocketAddr::from(([127, 0, 0, 1], 7_999));
        self.reset();
    }

    /// Resets the endpoint and opens it again in a new epoch.
    fn reset(&mut self) {
        let (_, Half::Tx(tx)) = self.halves.pop().unwrap() else {
            panic!("the TX half");
        };
        let mut endpoint = SocketsEndpoint::join(*tx, self.rx.take().unwrap())
            .ok()
            .unwrap();
        let mut report = TxReport::new();
        while endpoint.reset(&mut report).more {
            while report.pop_front().is_some() {}
        }
        while report.pop_front().is_some() {}
        let _ = endpoint.reopen(&self.config).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        self.halves.push((ENDPOINT, Half::tx(tx)));
        self.rx = Some(rx);
    }

    /// The publisher is done and the publication is removed, with a linger.
    fn finish(&mut self) {
        self.log.publications.clear();
        self.log.conductors[0].seal().unwrap();
        let _ = self.log.conductors[0].duty_cycle().unwrap();
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(8).unwrap());
        let _ = self.sender.command(AgentCommand::<Os>::RemovePublication {
            reply: replies.reserve().unwrap(),
            endpoint: ENDPOINT,
            alias: alias(),
            registration: identity().registration_id,
            linger: SECOND,
        });
    }

    /// Later cycles after an `end` send no frame of `kind`.
    fn stays_silent(&mut self, end: End, kind: Kind) {
        self.accept(16);
        for _ in 0..3 {
            self.now += 100_000_000;
            self.duty();
        }
        assert_eq!(self.count(kind), 0, "{end:?}: a later cycle");
    }
}

/// ADR-0151, 1.1: the end between the copies of one datagram. The first
/// destination has it, the other never gets it. The record says that somebody has
/// it whole, and the rows say who.
#[test]
fn an_end_between_two_copies_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::live(false, None);
        fan.append(1);
        fan.accept(2);
        fan.end_after(end, Kind::Data, 1);
        fan.duty();
        let sent = fan.sent();
        let Some(end) = end else {
            assert_eq!(sent.len(), 2, "one for each");
            assert_ne!(sent[0].0, sent[1].0);
            assert_eq!(fan.record(0), Record::Submitted);
            continue;
        };
        assert_eq!(sent.len(), 1, "{end:?}: {sent:?}");
        fan.duty();
        assert_eq!(fan.count(Kind::Data), 0, "{end:?}");
        // A proof decides at once, also while a lease alone holds the rest.
        assert_eq!(fan.record(0), Record::Submitted);
        if end == End::Lease {
            fan.close();
            fan.duty();
        }
        assert_eq!(fan.applied(), (3, 0));
        for (address, row) in [a(), b()].map(|address| (address, fan.row(address))) {
            let has = address == sent[0].0;
            assert!(row.served);
            assert_eq!(row.runs[0], ProvenRun::new(0, if has { FRAME } else { 0 }));
        }
    }
}

/// A close before any copy: nobody has it, and its record says so.
#[test]
fn a_close_before_any_copy_aborts_the_message() {
    let mut fan = Fan::live(false, None);
    fan.append(2);
    fan.duty();
    assert_eq!(fan.count(Kind::Data), 2, "tried and refused by the socket");
    fan.close();
    fan.accept(4);
    fan.duty();
    fan.duty();
    assert_eq!(fan.count(Kind::Data), 0);
    assert_eq!(fan.applied(), (3, 0), "what the socket refused came back");
    assert_eq!(fan.record(0), Record::Aborted);
    assert_eq!(fan.record(FRAME), Record::Aborted);
}

/// A repair of three datagrams to B, with an end after the first.
#[test]
fn an_end_between_two_repairs_keeps_back_the_rest() {
    for end in ENDS {
        let mut fan = Fan::live(true, None);
        fan.append(3);
        fan.accept(6);
        fan.duty();
        assert_eq!(fan.count(Kind::Data), 6);
        fan.nak(b(), 0, 3 * FRAME);
        fan.accept(3);
        fan.end_after(end, Kind::Data, 1);
        fan.duty();
        let sent = fan.sent();
        assert!(sent.iter().all(|sent| *sent == (b(), Kind::Data)));
        assert_eq!(sent.len(), if end.is_some() { 1 } else { 3 }, "{end:?}");
        if let Some(end) = end {
            fan.stays_silent(end, Kind::Data);
        }
    }
}

/// ADR-0151, 1.3: what only A has is a first exposure for B, also as the
/// catch-up after a reset. It takes no tokens, since A's copy paid.
#[test]
fn a_catch_up_is_paid_once_and_ends_with_the_guard() {
    for end in ENDS {
        let mut fan = Fan::live(true, Some(rate(10)));
        fan.append(2);
        // The socket takes two datagrams and then blocks: one destination has
        // both, whichever is served first.
        fan.accept(2);
        fan.duty();
        let first: Vec<_> = fan.sent();
        let served = first[0].0;
        assert!(first[..2].iter().all(|(to, _)| *to == served), "{first:?}");
        assert_eq!(fan.tokens(), 8);
        fan.reset();
        fan.accept(2);
        fan.end_after(end, Kind::Data, 1);
        fan.duty();
        let caught_up = fan.sent();
        assert!(
            caught_up
                .iter()
                .all(|(to, kind)| *to != served && *kind == Kind::Data),
            "{caught_up:?}"
        );
        assert_eq!(fan.tokens(), 8, "{end:?}: paid by the other's copies");
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(caught_up.len(), expected, "{end:?}");
        if let Some(end) = end {
            fan.stays_silent(end, Kind::Data);
        }
    }
}

/// The idle heartbeats of two destinations.
#[test]
fn an_end_between_two_heartbeats_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::live(false, None);
        fan.duty();
        let _ = fan.sent();
        fan.now += 100_000_000;
        fan.accept(8);
        fan.end_after(end, Kind::Heartbeat, 1);
        fan.duty();
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(fan.count(Kind::Heartbeat), expected, "{end:?}");
        if let Some(end) = end {
            fan.stays_silent(end, Kind::Heartbeat);
        }
    }
}

/// The EOS of a removed publication.
#[test]
fn an_end_between_two_eos_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::live(false, None);
        fan.append(1);
        fan.accept(8);
        fan.duty();
        fan.finish();
        let _ = fan.sent();
        fan.end_after(end, Kind::Eos, 1);
        fan.duty();
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(fan.count(Kind::Eos), expected, "{end:?}");
        if let Some(end) = end {
            fan.stays_silent(end, Kind::Eos);
            assert_eq!(fan.sender.counters().removals_guard_closed, 1);
        }
    }
}

/// The SETUP ANNOUNCE of two destinations without a receiver.
#[test]
fn an_end_between_two_announces_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::new(false, None);
        fan.accept(8);
        fan.end_after(end, Kind::Announce, 1);
        fan.duty();
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(fan.count(Kind::Announce), expected, "{end:?}");
        if let Some(end) = end {
            fan.stays_silent(end, Kind::Announce);
        }
    }
}

/// A CHALLENGE after the end gets no ANSWER.
#[test]
fn a_challenge_after_the_end_gets_no_answer() {
    use karyos_protocol::network::RspChallenge;

    for end in ENDS {
        let mut fan = Fan::live(false, None);
        fan.accept(16);
        fan.append(1);
        fan.end_after(end, Kind::Data, 1);
        fan.duty();
        let _ = fan.sent();
        let control = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: [1, 2],
                nonce: [3, 4],
            },
        });
        fan.role
            .to_sender
            .try_post(super::super::ControlItem::Incoming {
                endpoint: ENDPOINT,
                source: b(),
                control,
                seen: 0,
            })
            .unwrap();
        fan.duty();
        let expected = usize::from(end.is_none());
        assert_eq!(fan.count(Kind::Answer), expected, "{end:?}");
    }
}

/// The ERRs of two receivers whose NAKs start inside a frame.
#[test]
fn an_end_between_two_errs_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::live(true, None);
        fan.append(2);
        fan.accept(16);
        fan.duty();
        let _ = fan.sent();
        fan.nak(a(), 32, 1024);
        fan.nak(b(), 32, 1024);
        fan.end_after(end, Kind::Err, 1);
        fan.duty();
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(fan.count(Kind::Err), expected, "{end:?}");
    }
}

/// An ERR that the round of repairs of the end left behind does not leave.
#[test]
fn an_err_does_not_leave_after_an_end_among_the_repairs() {
    for end in ENDS {
        let mut fan = Fan::live(true, None);
        fan.append(2);
        fan.accept(16);
        fan.duty();
        let _ = fan.sent();
        fan.nak(a(), 0, FRAME);
        fan.nak(b(), 32, 1024);
        fan.end_after(end, Kind::Data, 1);
        fan.duty();
        assert_eq!(fan.count(Kind::Err), usize::from(end.is_none()), "{end:?}");
    }
}

/// The path heartbeats of two destinations.
#[test]
fn an_end_between_two_path_heartbeats_keeps_back_the_second() {
    for end in ENDS {
        let mut fan = Fan::live(false, None);
        fan.accept(32);
        fan.duty();
        let _ = fan.sent();
        // Before a lane's own heartbeat, which would do as well.
        fan.sender.path_heartbeat_interval = 1_000_000;
        fan.now += 1_000_000;
        fan.end_after(end, Kind::PathHeartbeat, 1);
        fan.duty();
        let expected = if end.is_some() { 1 } else { 2 };
        assert_eq!(fan.count(Kind::PathHeartbeat), expected, "{end:?}");
    }
}

/// ADR-0151, section 6: the copies of a datagram take the tokens of one, and a
/// removal gives none back for what may have left.
#[test]
fn copies_share_one_charge_and_a_removal_gives_none_back() {
    let mut fan = Fan::live(false, Some(rate(2)));
    fan.append(3);
    fan.accept(3);
    fan.unknown();
    fan.duty();
    let sent = fan.sent();
    assert_eq!(sent.len(), 4, "two datagrams, each to both");
    assert_eq!(fan.tokens(), 0);
    // The one served last has the unknown exposure.
    let (kept, lost) = (sent[0].0, sent[3].0);
    assert_ne!(kept, lost);
    fan.remove(lost);
    fan.duty();
    assert_eq!(fan.tokens(), 0);
    assert_eq!(fan.count(Kind::Data), 0, "the third waits for a token");
    fan.now += 1_000;
    fan.accept(1);
    fan.duty();
    assert_eq!(fan.sent(), [(kept, Kind::Data)]);
}

/// ADR-0151, 4.6: a copy to B is of unknown exposure, B is removed and C gets
/// its seat. The close is applied and not effective until B's queues are
/// closed. B holds no record back.
#[test]
fn a_removal_releases_no_unknown_exposure() {
    let mut fan = Fan::live(false, None);
    fan.append(1);
    fan.accept(1);
    fan.unknown();
    fan.duty();
    let sent = fan.sent();
    assert_eq!(sent.len(), 2);
    let (kept, lost) = (sent[0].0, sent[1].0);
    // Its queues take some cycles to close.
    fan.sender.close_in_flight = 4;
    fan.remove(lost);
    assert_eq!(fan.change(c(), true), DestinationChange::Added);
    fan.join(c());
    fan.append(1);
    fan.accept(2);
    fan.duty();
    let next = fan.sent();
    assert_eq!(next.len(), 2, "{next:?}");
    assert!(next.iter().all(|(to, _)| *to == kept || *to == c()));
    assert_eq!(fan.record(0), Record::Submitted);
    assert_eq!(fan.record(FRAME), Record::Submitted, "not held back");
    fan.close();
    fan.duty();
    assert_eq!(fan.applied(), (3, 1), "applied, not effective");
    let mut duties = 0;
    while fan.applied().1 > 0 {
        fan.duty();
        duties += 1;
        assert!(duties < 10, "never effective");
    }
    assert!(duties > 0);
    assert_eq!(fan.applied(), (3, 0));
}

/// The same when the endpoint is reset instead of the queues closed.
#[test]
fn a_reset_ends_what_a_removed_destination_had_in_flight() {
    let mut fan = Fan::live(false, None);
    fan.append(1);
    fan.accept(1);
    fan.unknown();
    fan.duty();
    let lost = fan.sent()[1].0;
    fan.sender.close_in_flight = 100;
    fan.remove(lost);
    fan.close();
    fan.duty();
    assert_eq!(fan.applied(), (3, 1));
    fan.reset();
    fan.duty();
    fan.duty();
    assert_eq!(fan.applied(), (3, 0));
}

/// karyos#1758: the sender gave the half back, and the endpoint never opens again. What
/// each destination had in flight, a removed one included, waits for the proof that
/// the epoch is over.
#[test]
fn an_absent_half_ends_nothing_of_the_destinations() {
    for reliable in [false, true] {
        for remove in [false, true] {
            for session in [false, true] {
                for first in [false, true] {
                    let what = format!("{reliable} {remove} {session} {first}");
                    let mut fan = Fan::live(reliable, None);
                    let ended = EndedBefore::default();
                    fan.sender.publications[0].set_ended(|_| Some(ended.clone()));
                    fan.append(1);
                    fan.accept(1);
                    fan.unknown();
                    fan.duty();
                    let lost = fan.sent()[1].0;
                    if remove {
                        fan.sender.close_in_flight = 100;
                        fan.remove(lost);
                    }
                    if !session {
                        fan.now += AgentConfig::default().image_liveness_timeout + 1;
                        fan.duty();
                    }
                    let _ = fan.halves.pop();
                    if first {
                        fan.close();
                    }
                    for _ in 0..3 {
                        fan.duty();
                    }
                    assert_eq!(fan.gate().in_flight(), Some(1), "{what}");
                    ended.reset(BackendEpoch::FIRST);
                    fan.duty();
                    if !first {
                        fan.close();
                    }
                    fan.duty();
                    assert_eq!(fan.applied(), (3, 0), "{what}");
                    assert_eq!(fan.record(0), Record::Submitted, "{what}: one has it");
                }
            }
        }
    }
}

/// The last epoch that an endpoint can have ends as every other one. What was exposed
/// in it is settled, though the one before it was settled without a half too.
#[test]
fn the_last_two_epochs_both_end_without_a_half() {
    let last = BackendEpoch::new(NonZeroU32::MAX);
    let before = BackendEpoch::new(NonZeroU32::new(u32::MAX - 1).unwrap());
    for session in [false, true] {
        let mut fan = Fan::live(false, None);
        let ended = EndedBefore::default();
        fan.sender.publications[0].set_ended(|_| Some(ended.clone()));
        for epoch in [before, last] {
            fan.append(1);
            fan.accept(1);
            fan.unknown();
            fan.duty();
            assert_eq!(fan.gate().in_flight(), Some(1), "{session} {epoch:?}");
            // The scripted endpoint has early epochs.
            fan.sender.publications[0].set_opened(epoch);
            if !session && epoch == last {
                fan.now += AgentConfig::default().image_liveness_timeout + 1;
            }
            let half = fan.halves.pop().unwrap();
            fan.duty();
            assert_eq!(fan.gate().in_flight(), Some(1), "{session} {epoch:?}");
            ended.reset(epoch);
            fan.duty();
            assert_eq!(fan.gate().in_flight(), Some(0), "{session} {epoch:?}");
            assert!(!fan.sender.publications[0].settle_without_half(), "once");
            fan.halves.push(half);
            fan.reset();
        }
    }
}

/// ADR-0151, 4.5: a required destination that never answered, or that went
/// silent with DATA sent to it, holds no close back.
#[test]
fn a_close_waits_for_no_required_receiver() {
    for answered in [false, true] {
        let mut fan = Fan::of(Shape {
            destinations: &[a(), b()],
            required: &[b()],
            ..Shape::default()
        });
        assert!(fan.sender.publications[0].required_destinations().eq([b()]));
        fan.join(a());
        if answered {
            fan.join(b());
        }
        fan.accept(8);
        fan.append(2);
        fan.duty();
        let sent = fan.count(Kind::Data);
        assert_eq!(sent, if answered { 4 } else { 0 }, "held without it");
        fan.close();
        fan.duty();
        assert_eq!(fan.applied(), (3, 0), "{answered}");
        let record = if answered {
            Record::Submitted
        } else {
            Record::Aborted
        };
        assert_eq!(fan.record(0), record, "{answered}");
    }
}

/// The gate allocates nothing while a guarded fan-out sends.
#[test]
fn a_guarded_cycle_allocates_nothing() {
    let mut fan = Fan::live(true, Some(rate(100)));
    fan.append(1);
    fan.accept(2);
    fan.duty();
    fan.append(4);
    fan.accept(8);
    let before = fan.wire.lock().unwrap().len();
    let checks = fan.gate().counts().checks;
    let ((), allocations) = karyos_sys::alloc_count::count_allocations(|| fan.duty());
    assert_eq!(fan.wire.lock().unwrap().len(), before + 8);
    assert_eq!(allocations, 0);
    // The gate let them through, and took the tokens of four datagrams.
    assert_eq!(fan.gate().counts().checks, checks + 8);
    assert_eq!(fan.tokens(), 95);
}

/// A receiver that waits for nothing of its own is not slow: what the rate or
/// the lease holds in its queue says nothing of it (MD-7). One whose own window
/// is shut still is, also while the rate holds the others.
#[test]
fn a_destination_that_the_guard_holds_is_not_slow() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Held {
        Rate,
        Lease,
        Window,
        WindowAndRate,
    }
    for held in [Held::Rate, Held::Lease, Held::Window, Held::WindowAndRate] {
        let limited = matches!(held, Held::Rate | Held::WindowAndRate);
        let mut fan = Fan::of(Shape {
            rate: limited.then(|| rate(2)),
            destinations: &[a(), b()],
            strategy: Strategy::Max,
            ..Shape::default()
        });
        fan.accept(64);
        let shut = matches!(held, Held::Window | Held::WindowAndRate);
        // A window of two frames, and nothing that its receiver consumes.
        let window = if shut { 2 * FRAME } else { 32_768 };
        fan.join_with(a(), u32::try_from(window).unwrap());
        fan.duty();
        fan.append(if shut { 2 } else { 1 });
        fan.duty();
        if held == Held::Lease {
            CLOCK.with(|clock| clock.set(CUTOFF));
        }
        // A alone fills its queue. Then B comes, whose queue has room.
        fan.append(12);
        for _ in 0..4 {
            fan.duty();
        }
        fan.join(b());
        for _ in 0..16 {
            // A token for each cycle: B goes on, and A's window stays shut.
            fan.now += if held == Held::WindowAndRate {
                1_000
            } else {
                0
            };
            fan.duty();
        }
        let slow = fan.sender.publications[0].counters().removed_slow;
        assert_eq!(slow, u64::from(shut), "{held:?}");
        fan.sender.report_removals(|_: AgentEvent<Os>| true);
        assert_eq!(fan.destinations().contains(&a()), !shut, "{held:?}");
        assert!(fan.destinations().contains(&b()), "{held:?}");
    }
}

/// An endpoint that is reset ends what was in flight there, also when it comes
/// back at another address: then the session is not established any more, and a
/// closed publication is not served again.
#[test]
fn a_reset_ends_what_was_in_flight_also_for_a_session_that_ended() {
    for reliable in [false, true] {
        for close_first in [false, true] {
            for remove in [false, true] {
                let what = format!("{reliable} {close_first} {remove}");
                let mut fan = Fan::live(reliable, None);
                fan.append(1);
                fan.accept(1);
                fan.unknown();
                fan.duty();
                let lost = fan.sent()[1].0;
                if remove {
                    fan.sender.close_in_flight = 100;
                    fan.remove(lost);
                }
                if close_first {
                    fan.close();
                    fan.duty();
                    assert_eq!(fan.applied(), (3, 1), "{what}");
                }
                fan.reset_elsewhere();
                fan.duty();
                if !close_first {
                    assert_eq!(fan.gate().in_flight(), Some(0), "{what}");
                    fan.close();
                }
                fan.duty();
                assert_eq!(fan.applied(), (3, 0), "{what}");
                assert_eq!(fan.record(0), Record::Submitted, "{what}: one has it");
            }
        }
    }
}

/// karyos#1755: the sockets had no room, and then both receivers expired. The close
/// takes back what the queues of the destinations still hold in the cycle that
/// applies it, without a reset. Nothing leaves once there is room.
#[test]
fn a_close_without_a_session_takes_back_what_found_no_room() {
    for reliable in [false, true] {
        for taken in [0, 1] {
            let what = format!("{reliable} {taken}");
            let mut fan = Fan::live(reliable, None);
            fan.append(1);
            fan.accept(taken);
            fan.duty();
            fan.now += AgentConfig::default().image_liveness_timeout + 1;
            fan.duty();
            let outbound = &fan.sender.publications[0];
            assert!(
                !super::super::established(&fan.sender.sessions, outbound),
                "{what}"
            );
            let kept = u64::try_from(2 - taken).unwrap();
            assert_eq!(fan.gate().in_flight(), Some(kept), "{what}: open, so kept");
            fan.close();
            fan.duty();
            assert_eq!(fan.applied(), (3, 0), "{what}");
            let _ = fan.sent();
            fan.accept(64);
            for _ in 0..5 {
                fan.duty();
            }
            assert_eq!(fan.count(Kind::Data), 0, "{what}");
            assert_eq!(fan.applied(), (3, 0), "{what}");
            // The memberships that it was for had ended before the close.
            let record = [Record::Unknown, Record::Submitted];
            assert_eq!(fan.record(0), record[taken], "{what}");
        }
    }
}

/// After such a reset the publication goes on once its receivers answer again:
/// what the reset took back is not lost and not paid for twice.
#[test]
fn an_open_publication_goes_on_after_a_reset_at_another_address() {
    let mut fan = Fan::live(true, Some(rate(10)));
    fan.append(2);
    fan.accept(2);
    fan.duty();
    let served = fan.sent()[0].0;
    assert_eq!(fan.tokens(), 8);
    fan.reset_elsewhere();
    fan.duty();
    let _ = fan.sent();
    fan.join(a());
    fan.join(b());
    fan.append(1);
    fan.accept(32);
    for _ in 0..4 {
        fan.duty();
    }
    let sent = fan.sent();
    let to = |address| {
        let data = sent.iter().filter(|sent| **sent == (address, Kind::Data));
        data.count()
    };
    let other = if served == a() { b() } else { a() };
    assert_eq!((to(served), to(other)), (1, 3), "{sent:?}");
    assert_eq!(fan.tokens(), 7);
}

impl Fan {
    /// ANNOUNCEs to four more addresses, which wait behind control routes that
    /// do not close. Returns how many wait.
    fn waiting_announces(&mut self) -> usize {
        self.accept(64);
        let announce = self.announce();
        for port in 6_000..6_004 {
            let _ = self.send_announce(port, &announce);
            self.hold_routes(true);
        }
        let _ = self.sent();
        let waiting = self.sender.routes[0].routes.waiting();
        assert!(waiting >= 2, "{waiting}");
        waiting
    }

    fn announce(&self) -> Control {
        Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
            alias: alias(),
            identity: identity(),
            term: publication(ENDPOINT).term,
            lane_count: 1,
        })
    }

    fn send_announce(&mut self, port: u16, announce: &Control) -> super::super::Sent {
        let to = SocketAddr::from(([10, 0, 0, 20], port));
        self.sender
            .send_or_wait(&mut self.halves, ENDPOINT, to, announce)
    }

    fn hold_routes(&mut self, hold: bool) {
        self.sender.routes[0].routes.hold_closes = hold;
    }
}

/// The ANNOUNCEs that wait behind a closing control route ask the gate each on
/// its own, in a duty and before another control, which asks it too.
#[test]
fn an_end_among_waiting_announces_keeps_back_the_rest() {
    for by_duty in [true, false] {
        for end in ENDS {
            let mut fan = Fan::of(Shape {
                destinations: &[a(), b()],
                control_routes: 1,
                ..Shape::default()
            });
            let waiting = fan.waiting_announces();
            fan.hold_routes(false);
            fan.end_after(end, Kind::Announce, 1);
            if by_duty {
                fan.duty();
            } else {
                let announce = fan.announce();
                let _ = fan.send_announce(6_010, &announce);
            }
            let sent = fan.count(Kind::Announce);
            match end {
                None => assert!(sent > waiting, "{by_duty}: {sent} of {waiting}"),
                Some(end) => {
                    assert_eq!(sent, 1, "{by_duty} {end:?}");
                    fan.stays_silent(end, Kind::Announce);
                }
            }
        }
    }
}

/// The control right behind the ones that waited, when these were through.
#[test]
fn an_end_at_the_last_waiting_announce_keeps_back_the_control_behind_it() {
    for end in ENDS {
        let mut fan = Fan::of(Shape {
            destinations: &[a(), b()],
            control_routes: 1,
            ..Shape::default()
        });
        let waiting = fan.waiting_announces();
        fan.hold_routes(false);
        fan.end_after(end, Kind::Announce, waiting);
        let announce = fan.announce();
        let sent = fan.send_announce(6_010, &announce);
        assert_eq!(sent.submitted(), end.is_none(), "{end:?}");
        let expected = waiting + usize::from(end.is_none());
        assert_eq!(fan.count(Kind::Announce), expected, "{end:?}");
    }
}

/// A datagram that packs what was paid for with what was not takes the tokens of
/// all of it as a catch-up, at its exposure, and the next destination's takes
/// none.
#[test]
fn a_mixed_catch_up_takes_tokens_when_it_leaves() {
    for turns in 0..2 {
        let mut fan = Fan::live(true, Some(rate(3)));
        for _ in 0..turns {
            fan.duty();
        }
        // The first message is sent to one destination, which then pays for the
        // second. The socket takes nothing more, so nobody pays for the third.
        fan.accept(1);
        for left in [2, 1, 1] {
            fan.append_of(100);
            fan.duty();
            assert_eq!(fan.tokens(), left);
        }
        let served = fan.sent()[0].0;
        fan.reset();
        fan.now += 3_000;
        fan.accept(16);
        fan.duty();
        let sent = fan.sent();
        assert!(sent.iter().all(|(_, kind)| *kind == Kind::Data));
        assert_eq!(sent.len(), 2, "one datagram to each: {sent:?}");
        let messages = if sent[0].0 == served { 2 } else { 3 };
        assert_eq!(fan.tokens(), 3 - messages, "{sent:?}");
    }
}

/// On one path too, an ERR does not leave once a repair of its round found the
/// guard closed or its lease at an end. Each of them asks the gate.
#[test]
fn an_err_on_one_path_does_not_leave_after_a_close_among_the_repairs() {
    for end in ENDS {
        let mut fan = Fan::of(Shape {
            reliable: true,
            ..Shape::default()
        });
        fan.join(a());
        fan.accept(32);
        fan.duty();
        fan.append(3);
        fan.duty();
        assert_eq!(fan.count(Kind::Data), 3);
        let publication = &mut fan.sender.publications[0];
        publication
            .guard_gate_mut()
            .unwrap()
            .note_unsent(0, (FRAME, 2 * FRAME));
        fan.nak(a(), 2 * FRAME + 32, 512);
        fan.nak(a(), 0, FRAME);
        fan.nak(a(), FRAME, FRAME);
        fan.end_after(end, Kind::Data, 1);
        let checks = fan.gate().counts().checks;
        fan.duty();
        // The two repairs and the ERR, or the round ends at the second repair.
        let asked = if end.is_some() { 2 } else { 3 };
        assert_eq!(fan.gate().counts().checks, checks + asked, "{end:?}");
        let sent = fan.sent();
        let of = |kind| sent.iter().filter(|(_, sent)| *sent == kind).count();
        assert_eq!(of(Kind::Data), if end.is_some() { 1 } else { 2 }, "{end:?}");
        assert_eq!(of(Kind::Err), usize::from(end.is_none()), "{end:?}");
        if end == Some(End::Close) {
            assert_eq!(fan.applied(), (3, 0));
        }
    }
}
