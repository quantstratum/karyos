// SPDX-License-Identifier: Apache-2.0

//! Regression tests for karyos#1731: the endpoint of a guarded publication is
//! reset once its session has ended, so it is not served. What was in flight in
//! the old queues is settled all the same if its guard closed. If the guard is
//! open, it is sent again once a receiver answers.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};

use karyos_io::backend::{InstanceId, TxReport};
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
use super::super::super::{AgentCommand, AgentConfig, AgentEvent, EndpointId, Half};
use super::super::SenderRole;
use super::{Halves, Rxs, alias, loopback, publication, sm_answer, sm_status};
use crate::agents::test_backend::Os;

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
}

/// A reliable guarded publication over one path or two, whose first datagram
/// left on each and whose second one left a doubt on the last.
struct Rig {
    sender: SenderRole,
    halves: Halves,
    rxs: Rxs,
    log: TestLog,
    observers: Vec<ScriptedSocket>,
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
        let mut rig = Self {
            sender,
            halves: Vec::new(),
            rxs: Vec::new(),
            log,
            observers: Vec::new(),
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
            accept(other, 8);
        }
        if doubt == Doubt::Unknown {
            last.push_send(SendResult::Sent {
                sent: 0,
                error: None,
            });
        }
        rig.cycles(1);
        assert_eq!(rig.in_flight(), 1);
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
        let rxs = std::mem::take(&mut self.rxs);
        let halves = std::mem::take(&mut self.halves);
        for ((id, half), rx) in halves.into_iter().zip(rxs) {
            let Half::Tx(tx) = half else {
                panic!("not a TX half");
            };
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
            self.halves.push((id, Half::tx(tx)));
            self.rxs.push(rx);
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
/// expired, and the guard closed before or after the reset.
#[test]
fn a_close_is_effective_after_a_reset_that_the_publication_did_not_need() {
    for paths in [1, 2] {
        for closed_first in [true, false] {
            let case = format!("{paths} paths, closed first {closed_first}");
            let mut rig = Rig::new(paths, Doubt::Blocked);
            rig.expire();
            if closed_first {
                rig.close();
                rig.cycles(1);
                assert_eq!(rig.applied(), (3, 1), "{case}");
            }
            assert!(!rig.sender.publications[0].needs_reset(), "{case}");
            rig.reset(End::Expired);
            if !closed_first {
                rig.cycles(1);
                assert_eq!(rig.in_flight(), 1, "{case}: an open lane keeps it");
                rig.close();
            }
            rig.cycles(1);
            assert_eq!(rig.applied(), (3, 0), "{case}");
        }
    }
}

/// One path, with a session: the endpoint is back and has no route left for the
/// publication, so its queues do not open again. Its close does not wait for them.
#[test]
fn a_close_is_effective_after_a_reset_when_the_queues_do_not_open() {
    use karyos_io::backend::driver::TxHalf;

    let mut rig = Rig::new(1, Doubt::Unknown);
    rig.close();
    rig.cycles(1);
    assert_eq!(rig.applied(), (3, 1));
    rig.reset(End::Expired);
    let Half::Tx(tx) = &mut rig.halves[0].1 else {
        panic!("not a TX half");
    };
    let mut taken = 0u16;
    while tx
        .add_route(SocketAddr::from(([10, 0, 1, 1], 5000 + taken)))
        .is_ok()
    {
        taken += 1;
    }
    rig.cycles(1);
    assert!(rig.established());
    assert_eq!(rig.sender.publications[0].counters().route_failures, 1);
    assert_eq!(rig.applied(), (3, 0));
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
