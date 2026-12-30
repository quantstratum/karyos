// SPDX-License-Identifier: Apache-2.0

//! Regression tests for karyos#1731: the endpoint of a guarded publication is
//! reset once its session has ended, so it is not served. What was in flight in
//! the old queues is settled all the same if its guard closed. If the guard is
//! open, it is sent again once a receiver answers. A datagram that waits for room
//! in its socket needs no reset for either (karyos#1755).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};

use karyos_io::backend::{BackendEpoch, InstanceId, TxReport};
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::network::{Datagram, classify};
use karyos_sys::applied_epoch::AppliedEpoch;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::AppendOptions;
use karyos_sys::rate_limit::{Rate, RatePolicy};
use karyos_sys::submission_frontier::SubmissionFrontier;
use karyos_sys::sync::Ordering;

use super::super::super::data::GuardSpec;
use super::super::super::data::testing::{TestLog, outbound_routed};
use super::super::super::ended::EndedBefore;
use super::super::super::{AgentCommand, AgentConfig, AgentEvent, EndpointId, Half};
use super::super::SenderRole;
use super::{Halves, Rxs, alias, loopback, publication, sm_answer, sm_status};
use crate::agents::test_backend::Os;

mod ended;

/// One message's aligned frame: its 32 byte header and 1000 bytes.
const FRAME: u64 = 1056;

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The endpoint comes back from its reset at another local address.
    Moved,
    /// Its receiver was silent too long, before the reset.
    Expired,
}

/// What the second datagram has in flight on the last path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doubt {
    /// Its report proves nothing. The endpoint needs a reset.
    Unknown,
    /// The socket had no room, so the queue still holds it. No reset is needed.
    Blocked,
    /// The same on every path: it left nowhere.
    AllBlocked,
}

/// A reliable guarded publication over one path or two, whose first datagram
/// left on each and whose second one left a doubt on the last.
struct Rig {
    sender: SenderRole,
    halves: Halves,
    rxs: Rxs,
    log: TestLog,
    observers: Vec<ScriptedSocket>,
    /// What the endpoint of each path has proven.
    ended: Vec<EndedBefore>,
    /// The first byte of the message in each DATA datagram, by path.
    seen: Vec<Arc<Mutex<Vec<u8>>>>,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<AppliedEpoch>,
    outcomes: Arc<SubmissionFrontier>,
    /// Which receiver answers. One that expired does not come back at once.
    receiver: u32,
    now: u64,
}

impl Rig {
    fn new(paths: u32, doubt: Doubt) -> Self {
        let (mut sender, _receiver) = super::super::roles(&AgentConfig::default()).unwrap();
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let cell = Arc::new(AppliedEpoch::new());
        let outcomes = Arc::new(SubmissionFrontier::new());
        let term = publication(EndpointId(1)).term;
        let (path, log) = if paths == 1 {
            super::super::super::data::testing::outbound(
                EndpointId(1),
                alias(),
                receiver(),
                term,
                1,
                true,
            )
        } else {
            let routes: Vec<_> = (1..=paths).map(|id| (EndpointId(id), receiver())).collect();
            outbound_routed(&routes, alias(), term, 1, true)
        };
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(4).unwrap());
        let added = sender.command(AgentCommand::<Os>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: publication(EndpointId(1)),
            outbound: path,
            guard: Some(GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: Some(RatePolicy {
                    messages: Rate {
                        per_second: 1,
                        burst: 20,
                    },
                    bytes: None,
                }),
                reserve: None,
                policy: None,
                frontier: Default::default(),
            }),
            roles: None,
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        let gate = sender.publications[0].guard_gate_mut().unwrap();
        gate.set_frontier(Arc::clone(&outcomes));
        let ended: Vec<_> = (0..paths).map(|_| EndedBefore::default()).collect();
        sender.publications[0].set_ended(|endpoint| {
            let path = usize::try_from(endpoint.0).unwrap() - 1;
            Some(ended[path].clone())
        });
        let mut rig = Self {
            sender,
            halves: Vec::new(),
            rxs: Vec::new(),
            log,
            observers: Vec::new(),
            ended,
            seen: Vec::new(),
            word,
            cell,
            outcomes,
            receiver: 1,
            now: 1,
        };
        for id in 1..=paths {
            rig.add_endpoint(id);
        }
        rig.answer();
        rig.commit(1);
        rig.accept(1);
        rig.cycles(3);
        let left: Vec<_> = rig.observers.iter().map(|o| o.remaining_sends()).collect();
        assert_eq!(left, vec![0; rig.observers.len()], "the scripts line up");
        // The second datagram: every path but the last takes it.
        rig.commit(2);
        let (last, others) = rig.observers.split_last().unwrap();
        for other in others {
            accept(other, if doubt == Doubt::AllBlocked { 0 } else { 8 });
        }
        if doubt == Doubt::Unknown {
            last.push_send(SendResult::Sent {
                sent: 0,
                error: None,
            });
        }
        rig.cycles(1);
        // A copy on each path without room.
        let copies = if doubt == Doubt::AllBlocked { paths } else { 1 };
        assert_eq!(rig.in_flight(), u64::from(copies));
        assert_eq!(
            rig.sender.publications[0].needs_reset(),
            doubt == Doubt::Unknown
        );
        rig
    }

    fn add_endpoint(&mut self, id: u32) {
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                if let Ok(Datagram::DataBatch(data)) = classify(datagram) {
                    record.lock().unwrap().push(data.bytes()[32]);
                }
            }
        }));
        let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        self.halves.push((EndpointId(id), Half::tx(tx)));
        self.rxs.push(rx);
        self.observers.push(observer);
        self.seen.push(seen);
    }

    /// The receiver answers on every path.
    fn answer(&mut self) {
        let boot_id = [7, u64::from(self.receiver)];
        let mut status = sm_status(boot_id, 0);
        status.receiver.receiver_id = self.receiver.into();
        for (endpoint, _) in &self.halves {
            let answer = sm_answer(boot_id, 0);
            self.sender
                .bind(*endpoint, receiver(), &answer, None, self.now);
            self.sender.status(*endpoint, receiver(), &status, self.now);
        }
    }

    fn commit(&mut self, byte: u8) {
        let _ = self.log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }

    /// Every socket takes its next `sends` sends.
    fn accept(&self, sends: usize) {
        for observer in &self.observers {
            accept(observer, sends);
        }
    }

    fn cycles(&mut self, count: usize) {
        for _ in 0..count {
            self.now += 1;
            let _ = self.sender.duty(&mut self.halves, self.now).unwrap();
        }
    }

    fn in_flight(&self) -> u64 {
        let gate = self.sender.publications[0].guard_gate().unwrap();
        gate.in_flight().unwrap()
    }

    fn tokens(&self) -> Option<u64> {
        let gate = self.sender.publications[0].guard_gate().unwrap();
        gate.message_tokens()
    }

    fn close(&self) {
        let _ = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
    }

    /// The acknowledged epoch and what it says is in flight.
    fn applied(&self) -> (u64, u64) {
        let applied = self.cell.try_read().unwrap();
        (applied.epoch, applied.in_flight)
    }

    fn established(&self) -> bool {
        super::super::established(&self.sender.sessions, &self.sender.publications[0])
    }

    fn expire(&mut self) {
        self.now += AgentConfig::default().image_liveness_timeout + 1;
        self.cycles(1);
        assert!(!self.established(), "its receiver expired");
        self.receiver += 1;
    }

    /// Resets every endpoint. With [`End::Moved`] each comes back at another
    /// local address.
    fn reset(&mut self, end: End) {
        for path in 0..self.halves.len() {
            self.reset_path(path, end);
        }
    }

    fn reset_path(&mut self, path: usize, end: End) {
        let (id, Half::Tx(tx)) = self.halves.remove(path) else {
            panic!("not a TX half");
        };
        let rx = self.rxs.remove(path);
        let mut endpoint = SocketsEndpoint::join(*tx, rx).ok().unwrap();
        let mut report = TxReport::new();
        while endpoint.reset(&mut report).more {
            while report.pop_front().is_some() {}
        }
        while report.pop_front().is_some() {}
        let local = match end {
            End::Moved => SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 4242))),
            End::Expired => loopback(),
        };
        let _ = endpoint.reopen(&local).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        self.halves.insert(path, (id, Half::tx(tx)));
        self.rxs.insert(path, rx);
    }

    /// The endpoint of `path` has no route left, so no queue opens there.
    fn take_routes(&mut self, path: usize) {
        use karyos_io::backend::driver::TxHalf;

        let Half::Tx(tx) = &mut self.halves[path].1 else {
            panic!("not a TX half");
        };
        let mut taken = 0u16;
        while tx
            .add_route(SocketAddr::from(([10, 0, 1, 1], 5000 + taken)))
            .is_ok()
        {
            taken += 1;
        }
    }

    /// The messages handed to each path's socket.
    fn sent(&self) -> Vec<Vec<u8>> {
        self.seen
            .iter()
            .map(|seen| seen.lock().unwrap().clone())
            .collect()
    }
}

impl Rig {
    /// Over `paths` paths, with nothing in flight.
    fn settled(paths: u32) -> Self {
        let mut rig = Self::new(paths, Doubt::Blocked);
        rig.accept(1);
        rig.cycles(2);
        assert_eq!(rig.in_flight(), 0);
        rig
    }

    fn routes(&mut self, path: usize) -> &mut crate::agents::control::ControlRoutes {
        let endpoint = Some(self.halves[path].0);
        let mut slots = self.sender.routes.iter_mut();
        let slot = slots.find(|slot| slot.endpoint == endpoint).unwrap();
        &mut slot.routes
    }

    fn announce(&mut self, path: usize) -> super::super::Sent {
        let announce = karyos_protocol::network::SetupAnnounce {
            alias: alias(),
            identity: super::identity(),
            term: publication(EndpointId(1)).term,
            lane_count: 1,
        };
        let to = SocketAddr::from(([10, 0, 0, 20], 6000));
        let endpoint = self.halves[path].0;
        let control = karyos_protocol::network::Control::SetupAnnounce(announce);
        let halves = &mut self.halves;
        self.sender.send_or_wait(halves, endpoint, to, &control)
    }

    /// An ANNOUNCE on `path` gets no proof, and its queue does not close.
    fn control_in_doubt(&mut self, path: usize) {
        // Until its script is empty, so that the next send is this one.
        accept(&self.observers[path], 1);
        while self.observers[path].remaining_sends() > 0 {
            assert!(self.announce(path).submitted());
        }
        self.routes(path).hold_closes = true;
        self.observers[path].push_send(SendResult::OutOfAbi { proven: 0 });
        assert_eq!(self.announce(path), super::super::Sent::Uncertain);
        assert_eq!(self.in_flight(), 1);
        self.accept(16);
    }
}

/// karyos#1734: a control in doubt on one of two paths is in flight until its queue is
/// closed, or until the reset of that path. The other path's changes nothing.
#[test]
fn a_control_in_doubt_on_one_of_two_paths_waits_for_that_path() {
    for path in [0, 1] {
        for reset in [false, true] {
            let mut rig = Rig::settled(2);
            rig.control_in_doubt(path);
            rig.close();
            rig.cycles(2);
            assert_eq!(rig.applied(), (3, 1), "{path} {reset}");
            rig.reset_path(1 - path, End::Expired);
            rig.cycles(2);
            assert_eq!(rig.applied(), (3, 1), "{path} {reset}: the other one");
            if reset {
                rig.reset_path(path, End::Expired);
            } else {
                rig.routes(path).hold_closes = false;
            }
            rig.cycles(2);
            assert_eq!(rig.applied(), (3, 0), "{path} {reset}");
        }
    }
}

/// karyos#1734: the DATA of a path is still of the epoch before the reset, since its
/// queues do not open again. A control that left in the new epoch is not settled by
/// that, whether the publication is served or not.
#[test]
fn a_new_control_in_doubt_outlives_the_old_queues_of_its_path() {
    for served in [true, false] {
        let mut rig = Rig::settled(2);
        rig.sender.publications[0].fail_route_open(1, true);
        rig.accept(8);
        rig.reset_path(1, End::Expired);
        rig.cycles(2);
        rig.control_in_doubt(1);
        if !served {
            rig.expire();
            assert_eq!(rig.in_flight(), 1, "{served}");
        }
        rig.close();
        for _ in 0..3 {
            rig.cycles(1);
            assert_eq!(rig.applied(), (3, 1), "{served}");
        }
        rig.reset_path(1, End::Expired);
        rig.cycles(2);
        assert_eq!(rig.applied(), (3, 0), "{served}");
    }
}

/// karyos#1734: a control in doubt waits for the proof that its own epoch is over when
/// the half of its path is missing, on one path or on either of two. If its path came
/// back without DATA queues, those are of the epoch before, and their end is not its.
#[test]
fn a_control_in_doubt_waits_for_its_epoch_without_a_half() {
    let later = BackendEpoch::FIRST.next().unwrap();
    for (paths, path) in [(1, 0), (2, 0), (2, 1)] {
        for session in [true, false] {
            for newer in [false, true] {
                for gone in [false, true] {
                    let case = format!("{paths} {path} {session} {newer} {gone}");
                    let mut rig = Rig::settled(paths);
                    let mut epoch = BackendEpoch::FIRST;
                    if newer {
                        rig.sender.publications[0].fail_route_open(path, true);
                        rig.accept(8);
                        rig.reset_path(path, End::Expired);
                        rig.ended[path].reset(epoch);
                        rig.cycles(2);
                        epoch = later;
                    }
                    rig.control_in_doubt(path);
                    if !session {
                        rig.expire();
                    }
                    let _ = rig.halves.remove(path);
                    rig.close();
                    rig.cycles(3);
                    assert_eq!(rig.applied(), (3, 1), "{case}");
                    if gone {
                        rig.ended[path].gone();
                    } else {
                        rig.ended[path].reset(epoch);
                    }
                    rig.cycles(1);
                    assert_eq!(rig.applied(), (3, 0), "{case}");
                }
            }
        }
    }
}

fn receiver() -> SocketAddr {
    "10.0.0.9:5000".parse().unwrap()
}

fn accept(observer: &ScriptedSocket, sends: usize) {
    for _ in 0..sends {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
}

/// The guard closes with one datagram in doubt, and the session has ended by the
/// time that the endpoint is back. The first cycle after the reset makes the
/// close effective, though nothing serves the publication again.
#[test]
fn a_close_is_effective_after_a_reset_without_a_session() {
    for paths in [1, 2] {
        for end in [End::Moved, End::Expired] {
            let case = format!("{paths} paths, {end:?}");
            let mut rig = Rig::new(paths, Doubt::Unknown);
            rig.close();
            rig.cycles(1);
            assert_eq!(rig.applied(), (3, 1), "{case}");
            if end == End::Expired {
                rig.expire();
                rig.cycles(3);
                assert_eq!(rig.applied(), (3, 1), "{case}: only the reset proves it");
            }
            let before = rig.sent();
            rig.reset(end);
            rig.accept(64);
            rig.cycles(1);
            assert!(!rig.established(), "{case}");
            assert_eq!(rig.applied(), (3, 0), "{case}");
            rig.cycles(5);
            assert_eq!(rig.applied(), (3, 0), "{case}");
            assert_eq!(rig.sent(), before, "{case}: nothing more leaves");
            // It may have left on the last path. With one path nothing else
            // proves it.
            let (_, at) = rig.outcomes.read(Lane::ZERO);
            assert!(at.sent_hi >= 2 * FRAME, "{case}: {at:?}");
            assert_eq!(at.unknown_hi >= 2 * FRAME, paths == 1, "{case}: {at:?}");
        }
    }
}

/// The same when no reset was needed: the socket had no room, the receiver
/// expired, and the guard closed after the reset.
#[test]
fn a_close_is_effective_after_a_reset_that_the_publication_did_not_need() {
    for paths in [1, 2] {
        let mut rig = Rig::new(paths, Doubt::Blocked);
        rig.expire();
        assert!(!rig.sender.publications[0].needs_reset(), "{paths} paths");
        rig.reset(End::Expired);
        rig.cycles(1);
        assert_eq!(rig.in_flight(), 1, "{paths} paths: an open lane keeps it");
        rig.close();
        rig.cycles(1);
        assert_eq!(rig.applied(), (3, 0), "{paths} paths");
    }
}

/// karyos#1755: without any reset, the close takes back what the queues still hold
/// in the cycle that applies it, on each path that is here. It does not leave once
/// there is room, and its message is `Submitted` only if a path had sent it.
#[test]
fn a_close_without_a_session_takes_back_what_found_no_room() {
    for (paths, doubt, away) in [
        (1, Doubt::Blocked, None),
        (2, Doubt::Blocked, None),
        (2, Doubt::Blocked, Some(0)),
        (2, Doubt::Blocked, Some(1)),
        (2, Doubt::AllBlocked, None),
        (2, Doubt::AllBlocked, Some(0)),
        (2, Doubt::AllBlocked, Some(1)),
    ] {
        let case = format!("{paths} paths, {doubt:?}, away {away:?}");
        let mut rig = Rig::new(paths, doubt);
        rig.expire();
        let (away_at, away) = (away, away.map(|path| (path, rig.halves.remove(path))));
        let before = rig.sent();
        rig.close();
        rig.cycles(1);
        assert!(!rig.established(), "{case}");
        // Nobody can ask a path that is away: what it held waits for its endpoint.
        let left = away_at.is_some_and(|path| path == 1 || doubt == Doubt::AllBlocked);
        assert_eq!(rig.applied(), (3, u64::from(left)), "{case}");
        if let Some(path) = away_at {
            rig.ended[path].reset(BackendEpoch::FIRST);
            rig.cycles(1);
            assert_eq!(rig.applied(), (3, 0), "{case}");
        }
        assert!(!rig.sender.publications[0].needs_reset(), "{case}");
        if let Some((path, half)) = away {
            rig.halves.insert(path, half);
        }
        rig.accept(64);
        rig.answer();
        rig.cycles(5);
        assert_eq!(rig.applied(), (3, 0), "{case}");
        assert_eq!(rig.sent(), before, "{case}: nothing more leaves");
        let (_, at) = rig.outcomes.read(Lane::ZERO);
        // `Submitted`, `Unknown` as nobody can ask a path that is away, or
        // `Aborted`.
        let (high, unknown) = match (paths, doubt, away_at) {
            (2, Doubt::Blocked, _) => (2 * FRAME, 0),
            (_, _, Some(_)) => (2 * FRAME, 2 * FRAME),
            _ => (FRAME, 0),
        };
        assert_eq!((at.sent_hi, at.resolved), (high, high), "{case}: {at:?}");
        assert_eq!(at.unknown_hi, unknown, "{case}: {at:?}");
    }
}

/// Both paths had no room, and one was reset: its new epoch does not know the old
/// queue, so only the other one is asked to give its copy back, and none refuses.
/// The same with a session, when the queues of the reset path do not open again.
#[test]
fn a_close_asks_no_reset_path_for_its_old_queue() {
    for reset in [0, 1] {
        for session in [false, true] {
            let case = format!("path {reset} reset, session {session}");
            let mut rig = Rig::new(2, Doubt::AllBlocked);
            rig.reset_path(reset, End::Expired);
            if session {
                rig.take_routes(reset);
            } else {
                rig.expire();
            }
            rig.close();
            rig.cycles(1);
            assert_eq!(rig.established(), session, "{case}");
            assert_eq!(rig.applied(), (3, 0), "{case}");
            let counters = rig.sender.publications[0].counters();
            assert_eq!(counters.queue_failures, 0, "{case}");
        }
    }
}

/// karyos#1758: the sender gave the half back and the endpoint is not reset yet, so
/// the backend can still have the work. Neither the absent half nor another path
/// proves anything. The end of the reset does, and also the end of the endpoint,
/// when it never opens again. With a session or without, and whether the guard closed
/// before the end or after it.
#[test]
fn an_absent_half_proves_nothing_until_its_endpoint_ends_the_epoch() {
    for (paths, away) in [(1, 1u8), (2, 1), (2, 2)] {
        for doubt in [Doubt::Unknown, Doubt::Blocked, Doubt::AllBlocked] {
            for session in [true, false] {
                for (first, gone) in [(true, false), (true, true), (false, false)] {
                    let case = format!("{paths} {away} {doubt:?} {session} {first} {gone}");
                    let mut rig = Rig::new(paths, doubt);
                    if !session {
                        rig.expire();
                    }
                    // The last path, or all of them.
                    for _ in 0..away {
                        let _ = rig.halves.pop();
                    }
                    if first {
                        rig.close();
                        rig.cycles(3);
                        let left = if doubt == Doubt::AllBlocked {
                            away
                        } else {
                            1u8
                        };
                        assert_eq!(rig.applied(), (3, u64::from(left)), "{case}");
                        // An epoch before it says nothing.
                        for ended in &rig.ended {
                            assert!(!ended.proves(BackendEpoch::FIRST), "{case}");
                        }
                    }
                    let ended = rig.ended.iter().rev();
                    for ended in ended.take(usize::from(away)) {
                        if gone {
                            ended.gone();
                        } else {
                            ended.reset(BackendEpoch::FIRST);
                        }
                    }
                    rig.cycles(1);
                    if !first {
                        rig.close();
                        rig.cycles(1);
                    }
                    assert_eq!(rig.applied(), (3, 0), "{case}");
                    // It is settled once.
                    assert!(!rig.sender.publications[0].settle_without_half(), "{case}");
                    rig.cycles(2);
                    assert_eq!(rig.applied(), (3, 0), "{case}");
                    let (_, at) = rig.outcomes.read(Lane::ZERO);
                    assert_eq!(at.sent_hi, 2 * FRAME, "{case}: it may have left");
                }
            }
        }
    }
}

/// A publication that waits for the first open of its guard counts one wait for each
/// duty, also while its endpoint has no half.
#[test]
fn a_duty_without_a_half_counts_one_wait_for_the_admission() {
    let (mut sender, _receiver) = super::super::roles(&AgentConfig::default()).unwrap();
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    let (mut outbound, _log) = super::super::super::data::testing::outbound(
        EndpointId(1),
        alias(),
        receiver(),
        publication(EndpointId(1)).term,
        1,
        true,
    );
    outbound.guard_remote(GuardSpec {
        lease: None,
        handoff_bound: 0,
        word,
        cell: Arc::new(AppliedEpoch::new()),
        epoch: 0,
        empty_since: None,
        rate: None,
        reserve: None,
        policy: None,
        frontier: Default::default(),
    });
    let (replies, _keep) =
        super::super::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(4).unwrap());
    let added = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    assert!(matches!(
        added,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let mut halves = Halves::new();
    for duty in 1..=3 {
        let _ = sender.duty(&mut halves, duty).unwrap();
        let waits = sender.publications[0].counters().admission_waits;
        assert_eq!(waits, duty);
    }
}

/// karyos#1758: the endpoint ended the epoch and is not back. The guard is open, so
/// the lane keeps its copies. When the half comes, it sends them as after any reset.
#[test]
fn an_open_publication_loses_nothing_when_the_reset_ends_before_the_reopen() {
    for paths in [1, 2] {
        let mut rig = Rig::new(paths, Doubt::Unknown);
        rig.expire();
        let before = rig.sent()[0].len();
        let last = rig.halves.len() - 1;
        rig.reset_path(last, End::Expired);
        let back = rig.halves.pop().unwrap();
        rig.ended[last].reset(BackendEpoch::FIRST);
        rig.cycles(3);
        rig.halves.push(back);
        rig.accept(64);
        rig.answer();
        rig.cycles(3);
        assert_eq!(rig.in_flight(), 0, "{paths}");
        rig.commit(3);
        rig.cycles(3);
        let sent = rig.sent().remove(0).split_off(before);
        assert!(sent.ends_with(&[3]), "{paths}: {sent:?}");
        let (_, at) = rig.outcomes.read(Lane::ZERO);
        assert_eq!(at.resolved, 3 * FRAME, "{paths}: {at:?}");
    }
}

/// While the guard is open the queue keeps it, without a session too. It leaves
/// once a receiver answers, and it is paid for once.
#[test]
fn an_open_publication_without_a_session_keeps_what_found_no_room() {
    for (paths, doubt) in [
        (1, Doubt::Blocked),
        (2, Doubt::Blocked),
        (2, Doubt::AllBlocked),
    ] {
        let case = format!("{paths} paths, {doubt:?}");
        let mut rig = Rig::new(paths, doubt);
        assert_eq!(rig.tokens(), Some(18), "{case}: two messages");
        rig.expire();
        let (refilled, before) = (rig.tokens(), rig.sent());
        let copies = rig.in_flight();
        rig.accept(64);
        rig.cycles(3);
        assert_eq!(rig.in_flight(), copies, "{case}");
        assert_eq!(rig.sent(), before, "{case}: nobody answers");
        rig.answer();
        rig.cycles(3);
        assert_eq!(rig.in_flight(), 0, "{case}");
        assert_eq!(rig.tokens(), refilled, "{case}: paid once");
        let mut sent = rig.sent();
        let last = sent
            .pop()
            .unwrap()
            .split_off(before[before.len() - 1].len());
        assert_eq!(last, [2], "{case}");
        let (_, at) = rig.outcomes.read(Lane::ZERO);
        assert_eq!(at.resolved, 2 * FRAME, "{case}: {at:?}");
    }
}

/// One path, with a session: the endpoint is back and has no route left for the
/// publication, so its queues do not open again. Its close does not wait for them.
#[test]
fn a_close_is_effective_after_a_reset_when_the_queues_do_not_open() {
    let mut rig = Rig::new(1, Doubt::Unknown);
    rig.close();
    rig.cycles(1);
    assert_eq!(rig.applied(), (3, 1));
    rig.reset(End::Expired);
    rig.take_routes(0);
    rig.cycles(1);
    assert!(rig.established());
    assert_eq!(rig.sender.publications[0].counters().route_failures, 1);
    assert_eq!(rig.applied(), (3, 0));
}

/// A publication asks for the reset of a path again and again until that reset ends the
/// epoch, which a later half shows, or what the endpoint told if there is no half. From
/// then on it asks for none, though its queues do not open. With a session or without.
#[test]
fn no_reset_is_asked_for_after_the_one_that_ended_the_epoch() {
    for paths in [1, 2] {
        for session in [true, false] {
            for half in [true, false] {
                let case = format!("{paths} paths, session {session}, half {half}");
                let mut rig = Rig::new(paths, Doubt::Unknown);
                let last = rig.halves.len() - 1;
                if !session {
                    rig.expire();
                }
                let asks = |rig: &mut Rig| {
                    let (own, mut asked) = (EndpointId(paths), 0);
                    for _ in 0..3 * crate::agents::data::RESET_REQUEST_CYCLES {
                        rig.cycles(1);
                        rig.sender.request_resets(|endpoint, _| {
                            assert_eq!(endpoint, own, "{case}");
                            asked += 1;
                            true
                        });
                    }
                    asked
                };
                rig.close();
                if !half {
                    let _ = rig.halves.pop();
                }
                assert_eq!(asks(&mut rig), 3, "{case}: before it");
                assert_eq!(rig.applied(), (3, 1), "{case}");
                if half {
                    rig.reset_path(last, End::Expired);
                    rig.take_routes(last);
                } else {
                    rig.ended[last].reset(BackendEpoch::FIRST);
                }
                assert_eq!(asks(&mut rig), 0, "{case}: after it");
                assert_eq!(rig.applied(), (3, 0), "{case}");
                assert_eq!(rig.established(), session, "{case}");
            }
        }
    }
}

/// The guard stays open: the lane keeps what it had in flight until a receiver
/// answers again. Then everything leaves, and what was paid is not paid twice.
#[test]
fn an_open_publication_loses_nothing_in_a_reset_without_a_session() {
    for paths in [1, 2] {
        for end in [End::Moved, End::Expired] {
            for doubt in [Doubt::Unknown, Doubt::Blocked] {
                let case = format!("{paths} paths, {end:?}, {doubt:?}");
                let mut rig = Rig::new(paths, doubt);
                assert_eq!(rig.tokens(), Some(18), "{case}: two messages");
                if end == End::Expired {
                    rig.expire();
                }
                let refilled = rig.tokens();
                let before = rig.sent()[0].len();
                rig.reset(end);
                rig.accept(64);
                rig.cycles(3);
                assert!(!rig.established(), "{case}");
                assert_eq!(rig.in_flight(), 1, "{case}: not served yet");
                rig.answer();
                rig.cycles(3);
                assert!(rig.established(), "{case}");
                assert_eq!(rig.in_flight(), 0, "{case}");
                assert_eq!(rig.tokens(), refilled, "{case}: paid once");
                rig.commit(3);
                rig.cycles(3);
                assert_eq!(rig.tokens(), refilled.map(|left| left - 1), "{case}");
                // The first path carries both: the one in doubt can wait to return.
                let sent = rig.sent().remove(0).split_off(before);
                assert!(sent.ends_with(&[2, 3]), "{case}: {sent:?}");
                let (_, at) = rig.outcomes.read(Lane::ZERO);
                assert_eq!(at.resolved, 3 * FRAME, "{case}: {at:?}");
            }
        }
    }
}
