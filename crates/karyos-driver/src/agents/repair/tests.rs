// SPDX-License-Identifier: Apache-2.0

//! The repair path over the scripted `SocketOps`: what a NAK makes it send.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use karyos_io::backend::{InstanceId, TxReport};
use karyos_io::sockets::endpoint::{Retired, SocketsConfig, SocketsEndpoint, SocketsRx, SocketsTx};
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::frame::Lane;
use karyos_protocol::network::{
    Alias, Identity, Nak, NakRange, NakReplyReason, Receiver, TermParams,
};
use karyos_sys::log_buffer::AppendOptions;

use super::super::EndpointId;
use super::super::data::Outbound;
use super::super::data::testing::{TestLog, outbound};
use super::{NakOutcome, RepairConfig};
use crate::repair::admission::Requester;
use crate::repair::scheduler::RepairBudget;

mod lost_queue;

/// The aligned length of one 1000-byte message's frame.
const FRAME: u64 = 1056;

const BUDGET: karyos_protocol::lanes::drr::Budget = karyos_protocol::lanes::drr::Budget {
    work: 64,
    bytes: 1 << 20,
};

fn identity() -> Identity {
    Identity {
        driver_id: [1, 2],
        registration_id: 1,
        incarnation: 1,
    }
}

fn alias() -> Alias {
    Alias {
        session_id: 5,
        stream_id: 6,
    }
}

/// A member at the start of the stream with a large window.
const MEMBER: Requester = Requester::Member {
    join: 0,
    consumption: 0,
    window: 1 << 20,
};

/// A reliable one-lane publication with its repair path, over a socket
/// that sends everything and records every datagram.
struct Rig {
    tx: SocketsTx<ScriptedSocket>,
    rx: SocketsRx<ScriptedSocket>,
    observer: ScriptedSocket,
    path: Box<Outbound>,
    log: TestLog,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Rig {
    fn new(config: &RepairConfig) -> Self {
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&sent);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                record.lock().unwrap().push(datagram.to_vec());
            }
        }));
        let rig_socket = observer.observer();
        let local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        let endpoint = SocketsEndpoint::open(&local, InstanceId::FIRST, socket).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        let term = TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        };
        let destination = SocketAddr::from(([127, 0, 0, 1], 41_000));
        let (mut path, log) = outbound(EndpointId(1), alias(), destination, term, 1, true);
        path.enable_repair(config, term.term_length, identity())
            .unwrap();
        Self {
            tx,
            rx,
            observer: rig_socket,
            path,
            log,
            sent,
        }
    }

    /// Appends `count` 1000-byte messages and sends them all.
    fn publish(&mut self, count: u8) {
        for i in 0..count {
            let _ = self.log.publications[0]
                .append(&[i; 1000], AppendOptions::default())
                .unwrap();
        }
        self.scripted(usize::from(count));
        let _ = self.path.serve(&mut self.tx, BUDGET, None, 0).unwrap();
    }

    /// Scripts `count` sends that the kernel takes.
    fn scripted(&self, count: usize) {
        for _ in 0..count {
            self.observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
    }

    fn nak(&mut self, start: u64, length: u32, now: u64) -> NakOutcome {
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length,
                start,
            },
        };
        self.path.nak(&nak, MEMBER, now)
    }

    fn repair(&mut self, budget: &mut RepairBudget, now: u64) -> u32 {
        self.path.serve_repair(&mut self.tx, budget, now)
    }

    fn datagrams(&self) -> Vec<Vec<u8>> {
        self.sent.lock().unwrap().clone()
    }

    /// Retires the endpoint, returning what it still holds.
    fn finish(self) {
        drop(self.log);
        let mut endpoint = SocketsEndpoint::join(self.tx, self.rx).ok().unwrap();
        let mut report = TxReport::new();
        while !matches!(endpoint.retire(&mut report), Retired::Complete { .. }) {
            while report.pop_front().is_some() {}
        }
    }
}

/// A NAK for submitted frames sends each of them again, byte for byte,
/// on the publication's route; the job then lingers, so an exact duplicate
/// sends nothing.
#[test]
fn a_nak_resends_the_frames_it_names() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(4);
    let first = rig.datagrams();
    assert_eq!(first.len(), 4);
    assert_eq!(rig.nak(FRAME, 2 * 1056, 1), NakOutcome::Queued);
    rig.scripted(2);
    let mut budget = RepairBudget::default();
    assert_eq!(rig.repair(&mut budget, 2), 2);
    let all = rig.datagrams();
    assert_eq!(&all[4..], &first[1..3]);
    assert_eq!(budget.bytes, RepairBudget::default().bytes - 2 * FRAME);
    assert!(budget.loads < RepairBudget::default().loads);
    assert_eq!(rig.path.repair().unwrap().counts().submitted, 2);
    // Within the linger: dropped, nothing sent.
    assert_eq!(rig.nak(FRAME, 2 * 1056, 3), NakOutcome::Dropped);
    assert_eq!(rig.path.repair().unwrap().counts().lingering, 1);
    rig.finish();
}

/// Admission's ERRs: a range beyond what was sent is invalid; one below
/// the retention floor is unavailable at the floor the reads enforce.
#[test]
fn admission_answers_ranges_it_cannot_serve() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(2);
    match rig.nak(2 * FRAME, 1056, 1) {
        NakOutcome::Reply(reply) => assert_eq!(reply.reason, NakReplyReason::RangeInvalid),
        other => panic!("{other:?}"),
    }
    // The sender's retention hold bounds the floor (its registration
    // follows what was submitted, with no required receiver): raise the
    // hold to the first frame and let the conductor raise the floor to it.
    assert_eq!(rig.path.readers()[0].sent_position(), 2 * FRAME);
    assert_eq!(rig.path.readers_mut()[0].hold_at(FRAME), Some(FRAME));
    let _ = rig.log.conductors[0].duty_cycle().unwrap();
    assert_eq!(rig.path.readers()[0].floor(), FRAME);
    match rig.nak(0, 1056, 2) {
        NakOutcome::Reply(reply) => assert_eq!(
            reply.reason,
            NakReplyReason::RangeUnavailable {
                lowest_retained: FRAME
            }
        ),
        other => panic!("{other:?}"),
    }
    rig.finish();
}

/// A NAK that is not a frame boundary is refused at its first head (step
/// 8) with RANGE_INVALID, through the ERR list.
#[test]
fn a_misaligned_nak_is_invalid_at_its_head() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(3);
    assert_eq!(rig.nak(FRAME + 32, 1024, 1), NakOutcome::Queued);
    let mut budget = RepairBudget::default();
    assert_eq!(rig.repair(&mut budget, 2), 0);
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].reason, NakReplyReason::RangeInvalid);
    assert_eq!(replies[0].range.start, FRAME + 32);
    // The same NAK again within `nak_reply_linger`: a new job, refused at
    // its head again, and its ERR held back by the linger.
    assert_eq!(rig.nak(FRAME + 32, 1024, 3), NakOutcome::Queued);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 4), 0);
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert_eq!(replies.len(), 1, "held by the ERR linger");
    rig.finish();
}

/// A NAK that ends inside the frame at its start names no whole frame:
/// the read bounded to its range is refused with RANGE_INVALID, through
/// the ERR list, never dropped without a reply (REVIEWER-01 on #412).
#[test]
fn a_nak_ending_inside_a_frame_is_invalid() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(3);
    assert_eq!(rig.nak(FRAME, 512, 1), NakOutcome::Queued);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 0);
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].reason, NakReplyReason::RangeInvalid);
    rig.finish();
}

/// Step 8 ERRs wait in a bounded list: past it they are dropped and
/// counted, never grown.
#[test]
fn step_8_errs_are_bounded() {
    let mut rig = Rig::new(&RepairConfig {
        replies: 1,
        ..RepairConfig::default()
    });
    rig.publish(3);
    for id in 1..=2 {
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: id,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length: 1024,
                start: FRAME + 32,
            },
        };
        assert_eq!(rig.path.nak(&nak, MEMBER, 1), NakOutcome::Queued);
    }
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 0);
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert_eq!(replies.len(), 1);
    assert_eq!(rig.path.repair().unwrap().counts().replies_full, 1);
    rig.finish();
}

/// Out of word 0 loads, a repair waits: the head read meets `Budget`
/// (six frames from the term's checkpoint, four loads to walk), the call
/// suspends with the job kept, nothing is refused, and the next cycle's
/// budget sends it.
#[test]
fn a_repair_waits_for_loads() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(6);
    assert_eq!(rig.nak(5 * FRAME, 1056, 1), NakOutcome::Queued);
    let mut budget = RepairBudget {
        bytes: 1 << 16,
        loads: 3,
    };
    assert_eq!(rig.repair(&mut budget, 2), 0);
    let suspended = |rig: &Rig| {
        rig.path
            .repair()
            .unwrap()
            .parts()
            .2
            .counts()
            .budget_suspended
    };
    assert_eq!(suspended(&rig), 1);
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert!(replies.is_empty());
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 3), 1);
    assert_eq!(suspended(&rig), 1);
    rig.finish();
}

/// Admission refuses below the retention floor, not below the registered
/// position: a NAK between the two is served.
#[test]
fn a_nak_below_the_registered_position_is_served() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(4);
    let first = rig.datagrams();
    // Registered at what was submitted, the fourth frame's end (no
    // required receiver); the hold keeps the floor at the start.
    assert_eq!(rig.path.readers()[0].sent_position(), 4 * FRAME);
    let _ = rig.log.conductors[0].duty_cycle().unwrap();
    assert_eq!(rig.path.readers()[0].floor(), 0);
    assert_eq!(rig.nak(FRAME, 1056, 1), NakOutcome::Queued);
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 1);
    assert_eq!(rig.datagrams().last(), first.get(1));
    rig.finish();
}

/// Repairs go on the publication's repair queue, outside the lane's: with
/// two lane frames staged in the lane's queue (the kernel refused them),
/// a repair call offers only the repaired frame and leaves the lane's read
/// position as it was; the lane's next send offers its two frames, in
/// order, and the repair is not among them.
#[test]
fn a_repair_leaves_the_lane_alone() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(2);
    for i in 2..4u8 {
        let _ = rig.log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
    // No scripted send: frames 2 and 3 are staged, the first offer refused.
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 0).unwrap();
    let position = rig.path.readers()[0].position();
    assert_eq!(position, 4 * FRAME);
    // The message number each datagram from `from` on carries.
    let offered = |rig: &Rig, from: usize| -> Vec<u8> {
        rig.datagrams()[from..]
            .iter()
            .map(|bytes| bytes[32])
            .collect()
    };
    let before = rig.datagrams().len();
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 1);
    assert_eq!(offered(&rig, before), [0]);
    assert_eq!(rig.path.readers()[0].position(), position);
    let before = rig.datagrams().len();
    rig.scripted(2);
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 0).unwrap();
    assert_eq!(offered(&rig, before), [2, 3]);
    rig.finish();
}

/// A repair whose exposure the backend cannot prove (a send result out of
/// its ABI) ends its job unresolved: counted, never retried, and no ERR.
#[test]
fn an_uncertain_repair_ends_its_job() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(2);
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    rig.observer.push_send(SendResult::OutOfAbi { proven: 0 });
    let _ = rig.repair(&mut RepairBudget::default(), 2);
    let unresolved = |rig: &Rig| rig.path.repair().unwrap().parts().2.counts().unresolved;
    assert_eq!(unresolved(&rig), 1);
    let sent = rig.datagrams().len();
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 3), 0);
    assert_eq!(rig.datagrams().len(), sent);
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert!(replies.is_empty());
    rig.finish();
}

/// A repair the kernel does not take is cancelled, not left in the queue:
/// the job keeps its cursor and the next call sends it once.
#[test]
fn an_unsent_repair_is_cancelled_and_retried() {
    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(2);
    let first = rig.datagrams();
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    // No scripted send: the kernel would block.
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 0);
    assert_eq!(rig.path.repair().unwrap().counts().cancelled, 1);
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 3), 1);
    let all = rig.datagrams();
    // The blocked attempt and the retry offered the same frame.
    assert_eq!(all.last(), first.first());
    assert_eq!(rig.path.repair().unwrap().counts().submitted, 1);
    assert!(!rig.path.needs_reset(), "the socket was full");
    rig.finish();
}

/// An open guard word at epoch 2, the guard's first open epoch after
/// creation.
fn open_guard() -> Arc<karyos_client::HeapWords> {
    use karyos_sys::sync::Ordering;

    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    let cell = &word.words()[0];
    cell.store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(cell, 1), Ok(2));
    word
}

/// #841 review, point 1, and #852's: a guard spec of a reincarnation
/// (`empty_since`) builds the sender gate as if empty when it began and
/// refilled to the guard's `now`, and the first incarnation's (`None`) with
/// a full bucket, so reincarnating buys no new burst.
#[test]
fn a_reincarnations_spec_builds_an_empty_gate() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    let policy = RatePolicy {
        messages: Rate {
            per_second: 1,
            burst: 4,
        },
        bytes: None,
    };
    for (empty_since, now, tokens) in [
        (None, 0, 4),
        (Some(0), 0, 0),
        // Begun 2 s before the guard command: 2 tokens earned since.
        (Some(1_000_000_000), 3_000_000_000, 2),
    ] {
        let mut rig = Rig::new(&RepairConfig::default());
        let word = open_guard();
        rig.path
            .guard(
                super::super::data::GuardSpec {
                    lease: None,
                    handoff_bound: 0,
                    word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                    cell: Arc::new(AppliedEpoch::new()),
                    epoch: 2,
                    empty_since,
                    rate: Some(policy),
                    reserve: None,
                    policy: None,
                    frontier: Default::default(),
                },
                now,
            )
            .unwrap();
        assert_eq!(
            rig.path.guard_gate().unwrap().message_tokens(),
            Some(tokens),
            "empty since {empty_since:?}, now {now}"
        );
    }
}

/// R-CORE-21 (karyos#840): a spec's reserve becomes its gate's control
/// bucket, full, of the reserve at the largest datagram, even for a
/// reincarnation whose publication bucket starts empty; with none the gate
/// has no control bucket.
#[test]
fn a_specs_reserve_becomes_its_gates_control_bucket() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    let policy = RatePolicy {
        messages: Rate {
            per_second: 4,
            burst: 4,
        },
        bytes: None,
    };
    let reserve = Rate {
        per_second: 2,
        burst: 3,
    };
    for spec_reserve in [Some(reserve), None] {
        let mut rig = Rig::new(&RepairConfig::default());
        let word = open_guard();
        rig.path
            .guard(
                super::super::data::GuardSpec {
                    lease: None,
                    handoff_bound: 0,
                    word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                    cell: Arc::new(AppliedEpoch::new()),
                    epoch: 2,
                    empty_since: Some(0),
                    rate: Some(policy),
                    reserve: spec_reserve,
                    policy: None,
                    frontier: Default::default(),
                },
                0,
            )
            .unwrap();
        let gate = rig.path.guard_gate().unwrap();
        assert_eq!(gate.message_tokens(), Some(0));
        assert_eq!(
            gate.control_message_tokens(),
            spec_reserve.map(|reserve| reserve.burst)
        );
        let control = gate.control_policy();
        assert_eq!(control.map(|control| control.messages), spec_reserve);
        if let Some(bytes) = control.and_then(|control| control.bytes) {
            assert_eq!(bytes.burst % 3, 0);
            assert_eq!(bytes.burst / 3, bytes.per_second / 2);
        }
    }
}

/// A guarded network publication runs the local close only (O-11, GC-6):
/// until the close it sends as before; after it, nothing at all leaves the
/// sender, first sends and repairs alike, no control is sent, and its
/// applied epoch, with the last positions submitted, reaches the close
/// acknowledgement's cell.
#[test]
fn a_guard_close_stops_every_submission() {
    use karyos_sys::applied_epoch::AppliedEpoch;

    let mut rig = Rig::new(&RepairConfig::default());
    let word = open_guard();
    let cell = Arc::new(AppliedEpoch::new());
    rig.path
        .guard(
            super::super::data::GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    rig.publish(2);
    assert_eq!(rig.datagrams().len(), 2, "open: sent as before");
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    // More is published, and a NAK names a frame already sent.
    for i in 0..2u8 {
        let _ = rig.log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
    rig.scripted(4);
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 1).unwrap();
    assert_eq!(rig.nak(0, 1056, 2), NakOutcome::Queued);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 3), 0);
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 4).unwrap();
    assert_eq!(rig.datagrams().len(), 2, "closed: nothing at all left");
    let mut replies = Vec::new();
    rig.path.drain_repair_replies(|reply| replies.push(*reply));
    assert!(replies.is_empty(), "no ERR either");
    let gate = rig.path.guard_gate().unwrap();
    assert!(gate.abort_cause(0).is_some());
    let applied = cell.try_read().unwrap();
    assert_eq!(applied.epoch, 3, "the closed epoch is applied");
    assert_eq!(applied.positions[0], 2 * FRAME);
    assert_eq!(applied.in_flight, 0);
    rig.finish();
}

/// SPEC §13 "Guard close gate" (contract-traceability-phase-2.md): the
/// sender reads the guard open and is permitted a retransmission, then
/// pauses at the system call, where the guard closes; the backend refuses
/// that admission (`EAGAIN`), so the retransmission stays pending, beside
/// a first send not yet staged. Once the sender applies the close, nothing
/// more is submitted, neither the pending retransmission nor the first
/// send, and the acknowledgement's cell lists the last position submitted
/// under the old epoch.
#[test]
fn a_close_at_the_system_call_stops_a_pending_repair_and_a_refused_admission() {
    let mut rig = Rig::new(&RepairConfig::default());
    let (word, cell) = guarded(&mut rig);
    rig.publish(2);
    assert_eq!(rig.datagrams().len(), 2, "open: sent as before");
    // A NAK for the first frame: a retransmission pending; and one more
    // message, a first send.
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    let _ = rig.log.publications[0]
        .append(&[2; 1000], AppendOptions::default())
        .unwrap();
    // At the next system call, after the gate's permit, the guard closes
    // and the backend refuses the admission.
    let record = Arc::clone(&rig.sent);
    let closing = Arc::clone(&word);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let once = Arc::clone(&armed);
    rig.observer.set_send_hook(Box::new(move |_, datagrams| {
        if once.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let _ = karyos_sys::guard::close(&closing.words()[0]).unwrap();
        }
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    rig.observer
        .push_send(SendResult::Error(karyos_io::sockets::ops::Errno::AGAIN));
    let mut budget = RepairBudget::default();
    let _ = rig.repair(&mut budget, 2);
    assert!(
        !armed.load(std::sync::atomic::Ordering::Relaxed),
        "the call was made"
    );
    assert!(rig.path.repair().unwrap().counts().submitted == 0);
    // The sender resumes: the backend would take everything now, yet the
    // gate denies both the pending retransmission and the first send.
    rig.scripted(8);
    for now in 3..8 {
        let _ = rig.path.serve(&mut rig.tx, BUDGET, None, now).unwrap();
        let _ = rig.repair(&mut RepairBudget::default(), now);
    }
    // The refused call recorded what it was handed; nothing went out after.
    let sent = rig.datagrams();
    assert_eq!(
        sent.len(),
        3,
        "the two first sends, then only the refused call's datagram"
    );
    assert_eq!(rig.path.repair().unwrap().counts().submitted, 0);
    let gate = rig.path.guard_gate().unwrap();
    assert!(gate.abort_cause(0).is_some());
    let applied = cell.try_read().unwrap();
    assert_eq!(applied.epoch, 3, "the close's epoch is applied");
    assert_eq!(
        applied.positions[0],
        2 * FRAME,
        "the last position submitted under the old epoch"
    );
    assert!(!rig.path.needs_reset(), "a closed gate");
    rig.finish();
}

/// The rig's publication guarded by a fresh open guard at epoch 2: the
/// word and the applied-epoch cell.
fn guarded(
    rig: &mut Rig,
) -> (
    Arc<karyos_client::HeapWords>,
    Arc<karyos_sys::applied_epoch::AppliedEpoch>,
) {
    let word = open_guard();
    let cell = Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new());
    rig.path
        .guard(
            super::super::data::GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    (word, cell)
}

/// #301 review P1: a head the kernel refused (would block) before a close
/// is exposed and pending; the aborted lane is never flushed again, so its
/// staged items are returned through the gate and the close's work drains
/// (in flight 0), with nothing more sent.
#[test]
fn a_close_after_a_refused_send_drains_its_work() {
    let mut rig = Rig::new(&RepairConfig::default());
    let (word, cell) = guarded(&mut rig);
    for i in 0..2u8 {
        let _ = rig.log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
    // No scripted send: the first head is exposed and refused, and stays
    // pending in its queue.
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 1).unwrap();
    assert_eq!(rig.path.guard_gate().unwrap().in_flight(), Some(1));
    let offered = rig.datagrams().len();
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 2).unwrap();
    assert_eq!(rig.datagrams().len(), offered, "nothing more is offered");
    assert_eq!(rig.path.guard_gate().unwrap().in_flight(), Some(0));
    let applied = cell.try_read().unwrap();
    assert_eq!((applied.epoch, applied.in_flight), (3, 0));
    rig.finish();
}

/// #301 review P2: a close that lands between cycles holds the next
/// cycle's repairs, which load the word before they run, not only the
/// close the last first sends saw.
#[test]
fn a_close_between_cycles_holds_the_next_repairs() {
    let mut rig = Rig::new(&RepairConfig::default());
    let (word, cell) = guarded(&mut rig);
    rig.publish(2);
    let sent = rig.datagrams().len();
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 2), 0);
    assert_eq!(rig.datagrams().len(), sent, "no repair after the close");
    assert_eq!(cell.try_read().unwrap().epoch, 3);
    assert!(!rig.path.needs_reset(), "a closed gate");
    rig.finish();
}

/// A guard word that closes itself right after its next `armed` Acquire
/// loads: a close that lands between a lane's probe and its exposure.
#[derive(Debug)]
struct ClosingWords {
    words: karyos_client::HeapWords,
    armed: karyos_sys::sync::AtomicU64,
}

impl karyos_sys::load_words::LoadWords for ClosingWords {
    fn len(&self) -> usize {
        self.words.len()
    }

    fn load(&self, index: usize) -> Option<u64> {
        self.words.load(index)
    }

    fn load_acquire(&self, index: usize) -> Option<u64> {
        use karyos_sys::sync::Ordering;

        let value = self.words.load_acquire(index);
        if self.armed.load(Ordering::Relaxed) == 1 {
            let _ = karyos_sys::guard::close(&self.words.words()[0]);
        }
        let armed = self.armed.load(Ordering::Relaxed);
        if armed > 0 {
            self.armed.store(armed - 1, Ordering::Relaxed);
        }
        value
    }
}

fn guard_spec(
    word: &Arc<impl karyos_client::SharedWords + 'static>,
    rate: Option<karyos_sys::rate_limit::RatePolicy>,
) -> (
    super::super::data::GuardSpec,
    Arc<karyos_sys::applied_epoch::AppliedEpoch>,
) {
    let cell = Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new());
    (
        super::super::data::GuardSpec {
            lease: None,
            handoff_bound: 0,
            word: Arc::clone(word) as Arc<dyn karyos_client::SharedWords>,
            cell: Arc::clone(&cell),
            epoch: 2,
            empty_since: None,
            rate,
            reserve: None,
            policy: None,
            frontier: Default::default(),
        },
        cell,
    )
}

/// The gate decides the exposure too, not only the probe: a close that
/// lands after the lane was found eligible still sends nothing; and a lane
/// found closed at its probe is never offered for exposure at all.
#[test]
fn a_close_between_probe_and_exposure_sends_nothing() {
    use karyos_sys::sync::Ordering;

    let mut rig = Rig::new(&RepairConfig::default());
    let word = Arc::new(ClosingWords {
        words: karyos_client::HeapWords::zeroed(1),
        armed: karyos_sys::sync::AtomicU64::new(0),
    });
    word.words.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words.words()[0], 1), Ok(2));
    let (spec, _cell) = guard_spec(&word, None);
    rig.path.guard(spec, 0).unwrap();
    let _ = rig.log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    rig.scripted(1);
    // The probe's load sees the guard open; the exposure's sees it closed.
    word.armed.store(1, Ordering::Relaxed);
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 1).unwrap();
    assert!(rig.datagrams().is_empty());
    let counts = rig.path.guard_gate().unwrap().counts();
    assert_eq!((counts.checks, counts.guard_denied), (1, 1));
    // Closed now: later probes find it closed and offer nothing.
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 2).unwrap();
    assert_eq!(rig.path.guard_gate().unwrap().counts().checks, 1);
    rig.finish();
}

/// The guard's rate is the publication's: a datagram starting a message
/// costs one message token, and one over the bucket waits.
#[test]
fn a_guard_rate_holds_messages() {
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    let mut rig = Rig::new(&RepairConfig::default());
    let word = open_guard();
    let (spec, _cell) = guard_spec(
        &word,
        Some(RatePolicy {
            messages: Rate {
                per_second: 1,
                burst: 1,
            },
            bytes: None,
        }),
    );
    rig.path.guard(spec, 0).unwrap();
    rig.publish(2);
    assert_eq!(rig.datagrams().len(), 1, "one message token");
    rig.finish();
}

/// After an endpoint reset a guarded lane reopens through its gate: the
/// heads the old queue held are settled there too, so the lane stages and
/// sends again.
#[test]
fn a_guarded_lane_sends_again_after_a_reset() {
    let rig = Rig::new(&RepairConfig::default());
    let Rig {
        tx,
        rx,
        observer,
        mut path,
        mut log,
        sent,
    } = rig;
    let word = open_guard();
    let (spec, _cell) = guard_spec(&word, None);
    path.guard(spec, 0).unwrap();
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    let mut tx = tx;
    // The kernel would block: the head stays pending in the old queue.
    let _ = path.serve(&mut tx, BUDGET, None, 1).unwrap();
    assert_eq!(path.counters().submitted, 0);
    let local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let mut endpoint = SocketsEndpoint::join(tx, rx).ok().unwrap();
    let mut report = TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
    let _ = endpoint.reopen(&local).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    let mut rig = Rig {
        tx,
        rx,
        observer,
        path,
        log,
        sent,
    };
    rig.scripted(1);
    let _ = rig.path.serve(&mut rig.tx, BUDGET, None, 2).unwrap();
    assert_eq!(
        rig.observer.remaining_sends(),
        0,
        "sent again after the reset"
    );
    assert_eq!(rig.path.counters().submitted, 1);
    assert_eq!(rig.path.counters().staged_refused, 0);
    rig.finish();
}

/// A guarded publication not served yet still applies a close: its applied
/// epoch reaches the close acknowledgement's cell.
#[test]
fn an_unserved_guarded_publication_applies_a_close() {
    let mut rig = Rig::new(&RepairConfig::default());
    let word = open_guard();
    let (spec, cell) = guard_spec(&word, None);
    rig.path.guard(spec, 0).unwrap();
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    rig.path.guard_tick(1);
    let applied = cell.try_read().unwrap();
    assert_eq!((applied.epoch, applied.in_flight), (3, 0));
    rig.finish();
}

/// An authenticated publication's repairs are sealed, each copy under a
/// fresh envelope sequence, and read short enough that the sealed datagram
/// stays within the MTU: two small frames that would fill it bare go as
/// one inner read of at most the MTU less the envelope.
#[test]
fn an_authenticated_repair_is_sealed_within_the_mtu() {
    use crate::wire_auth::{ENVELOPE_LEN, Party, Sealer, Verifier};
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&sent);
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    for _ in 0..64 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let endpoint = SocketsEndpoint::open(&local, InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let term = TermParams {
        term_length: 65_536,
        initial_term_id: 9,
        mtu: 1360,
    };
    let destination = SocketAddr::from(([127, 0, 0, 1], 41_000));
    let (mut path, mut log) = super::super::data::testing::outbound_wire(
        EndpointId(1),
        alias(),
        destination,
        term,
        1408,
        true,
    );
    path.enable_repair(&RepairConfig::default(), term.term_length, identity())
        .unwrap();
    let text = "format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n";
    let file = crate::wire_keys::parse("3-1.key", text.as_bytes()).unwrap();
    let party = Party::Sender {
        identity: identity(),
        lane_count: 1,
        receiver_boot_id: [3, 4],
        nonce: [5, 6],
    };
    path.require_auth().unwrap();
    path.install_sealer(Sealer::new(&file, party, alias()).unwrap())
        .unwrap();
    // Frames of 672 aligned bytes: two fill 1344 of a bare 1408 read.
    for i in 0..4_u8 {
        let _ = log.publications[0]
            .append(&[i; 640], AppendOptions::default())
            .unwrap();
    }
    let _ = path.serve(&mut tx, BUDGET, None, 0).unwrap();
    let first = sent.lock().unwrap().len();
    assert!(first > 0);
    let nak = Nak {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        range: NakRange {
            lane: Lane::ZERO,
            length: 4 * 672,
            start: 0,
        },
    };
    assert_eq!(path.nak(&nak, MEMBER, 1), NakOutcome::Queued);
    let mut budget = RepairBudget::default();
    assert!(path.serve_repair(&mut tx, &mut budget, 2) > 0);
    let all = sent.lock().unwrap().clone();
    assert!(all.len() > first, "no repair sent");
    let mut verifier = Verifier::new([&file], party, alias()).unwrap();
    let mut seqs = Vec::new();
    for bytes in &all {
        assert!(bytes.len() <= 1408, "{} bytes over the MTU", bytes.len());
        let opened = verifier.open(bytes, 0).unwrap();
        assert!(opened.frames <= 1408 - ENVELOPE_LEN);
        seqs.push(opened.seq);
    }
    // The repairs repeat frames already sent, under sequences of their
    // own: the window never refuses them as replays.
    assert!(seqs.windows(2).all(|pair| pair[1] > pair[0]), "{seqs:?}");
}

/// karyos#683 review (design §4, "the first send and every retry"): a
/// managed guard's lease holds repairs back as it holds first sends. Before
/// the cutoff a NAK is repaired; at the cutoff, the word still open and
/// unlatched, nothing is repaired; once latched, nothing either.
#[test]
fn a_managed_guards_lease_holds_repairs_at_the_cutoff_and_when_latched() {
    use karyos_sys::guard_lease::{LeaseCell, LeaseState};
    let mut rig = Rig::new(&RepairConfig::default());
    let word = open_guard();
    let lease = Arc::new(LeaseCell::new());
    lease.write(&word.words()[0], |_, state| {
        (
            LeaseState {
                cutoff: Some(100),
                latched: false,
                ..state
            },
            (),
        )
    });
    let (mut spec, _cell) = guard_spec(&word, None);
    spec.lease = Some(Arc::clone(&lease));
    rig.path.guard(spec, 0).unwrap();
    // The first sends' check reads this clock, before the cutoff.
    rig.path.set_guard_lease_clock(early_clock);
    // The two sends and the repair, handed over at the time of their check.
    rig.observer.push_monotonic_ns(&[early_clock(); 6]);
    rig.publish(2);
    let sent = rig.datagrams().len();
    assert_eq!(sent, 2, "sent before the cutoff");
    // Before the cutoff, repaired.
    assert_eq!(rig.nak(0, 1056, 10), NakOutcome::Queued);
    rig.scripted(1);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 50), 1);
    assert_eq!(rig.datagrams().len(), sent + 1);
    // At the cutoff, the word still open: the second datagram's repair is
    // held back.
    assert_eq!(rig.nak(1056, 1056, 100), NakOutcome::Queued);
    assert_eq!(rig.repair(&mut RepairBudget::default(), 100), 0);
    assert_eq!(rig.datagrams().len(), sent + 1, "no repair at the cutoff");
    // Latched under a later cutoff: held back too.
    lease.write(&word.words()[0], |_, state| {
        (
            LeaseState {
                cutoff: Some(1_000),
                latched: true,
                generation: state.generation + 1,
            },
            (),
        )
    });
    assert_eq!(rig.repair(&mut RepairBudget::default(), 200), 0);
    assert_eq!(rig.datagrams().len(), sent + 1, "no repair while latched");
    rig.finish();
}

/// A managed guard's check clock, well before the tests' cutoffs.
fn early_clock() -> u64 {
    10
}

/// A managed guard's check clock at the cutoff of the tests' leases.
fn cutoff_clock() -> u64 {
    100
}

/// karyos#1664, over one path: a repair of what this gate has not sent is
/// checked when it is exposed, by the lease's own clock. The round of repairs
/// began before the cutoff, so its first look lets the repair through; if the
/// lease expires before the exposure, nothing leaves and nothing is paid.
#[test]
fn a_repair_is_not_sent_once_the_lease_expired_within_its_round() {
    use karyos_sys::guard_lease::{LeaseCell, LeaseState};
    use karyos_sys::rate_limit::{Rate, RatePolicy};
    for (clock, repairs) in [
        (early_clock as fn() -> u64, 1),
        (cutoff_clock as fn() -> u64, 0),
    ] {
        let mut rig = Rig::new(&RepairConfig::default());
        // The guard begins after the first datagram: its gate did not send it.
        rig.publish(1);
        let word = open_guard();
        let lease = Arc::new(LeaseCell::new());
        lease.write(&word.words()[0], |_, state| {
            (
                LeaseState {
                    cutoff: Some(100),
                    latched: false,
                    ..state
                },
                (),
            )
        });
        let messages = Rate {
            per_second: 1,
            burst: 2,
        };
        let rate = RatePolicy {
            messages,
            bytes: None,
        };
        let (mut spec, _cell) = guard_spec(&word, Some(rate));
        spec.lease = Some(Arc::clone(&lease));
        spec.handoff_bound = 1_000;
        rig.path.guard(spec, 0).unwrap();
        rig.path.set_guard_lease_clock(clock);
        rig.observer.push_monotonic_ns(&[clock(), clock() + 10]);
        assert_eq!(rig.nak(0, 1056, 10), NakOutcome::Queued);
        let before = rig.datagrams().len();
        rig.scripted(1);
        let served = rig.repair(&mut RepairBudget::default(), 50);
        assert_eq!(served, repairs, "at {}", clock());
        let sent = u64::try_from(rig.datagrams().len() - before).unwrap();
        assert_eq!(sent, u64::from(repairs));
        let gate = rig.path.guard_gate().unwrap();
        assert!(!gate.lease_holds(0), "the round's look lets it through");
        assert_eq!(gate.message_tokens(), Some(2 - sent));
        assert_eq!(gate.unsent(0, 0, FRAME).is_some(), repairs == 0);
        rig.finish();
    }
}

/// #1319 review: a publication's handoff reaches its guard's gate through
/// the gates the sockets backend really holds (the publication's
/// `DataGate`), so a late handoff is reported in the lease and the gate
/// exposes nothing more (karyos#683, design §4).
#[test]
fn a_late_handoff_through_a_publications_gates_is_a_breach() {
    use karyos_sys::guard_lease::{LeaseCell, LeaseState};
    let mut rig = Rig::new(&RepairConfig::default());
    let word = open_guard();
    let lease = Arc::new(LeaseCell::new());
    lease.write(&word.words()[0], |_, state| {
        (
            LeaseState {
                cutoff: Some(100),
                latched: false,
                ..state
            },
            (),
        )
    });
    let (mut spec, _cell) = guard_spec(&word, None);
    spec.lease = Some(Arc::clone(&lease));
    spec.handoff_bound = 1_000;
    rig.path.guard(spec, 0).unwrap();
    rig.path.set_guard_lease_clock(early_clock);
    // Checked at 10, handed over between 10 and 200: it returned past the
    // cutoff, a late exposure.
    rig.observer.push_monotonic_ns(&[10, 200]);
    rig.publish(1);
    assert_eq!(rig.datagrams().len(), 1, "the late send itself went out");
    let (count, breach) = lease.breaches();
    assert_eq!(count, 1, "the handoff reached the guard's gate");
    assert_eq!((breach.t0, breach.t1, breach.cutoff), (10, 200, 100));
    // The gate exposes nothing more.
    rig.publish(1);
    assert_eq!(rig.datagrams().len(), 1, "nothing after a late exposure");
    rig.finish();
}

/// karyos#1664, over one path: a repair whose result is unknown was paid for
/// and may not have left, so the gate keeps its range for the check of the
/// next one. The guard begins after the first datagram, so this gate has not
/// sent it.
#[test]
fn a_repair_of_unknown_exposure_is_paid_for_and_still_checked() {
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    let mut rig = Rig::new(&RepairConfig::default());
    rig.publish(1);
    let messages = Rate {
        per_second: 1,
        burst: 2,
    };
    let spec = super::super::data::GuardSpec {
        lease: None,
        handoff_bound: 0,
        word: open_guard() as Arc<dyn karyos_client::SharedWords>,
        cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
        epoch: 2,
        empty_since: None,
        rate: Some(RatePolicy {
            messages,
            bytes: None,
        }),
        reserve: None,
        policy: None,
        frontier: Default::default(),
    };
    rig.path.guard(spec, 0).unwrap();
    let notes = |rig: &Rig| {
        let gate = rig.path.guard_gate().unwrap();
        let unsent = gate.unsent(0, 0, FRAME).is_some();
        (
            unsent,
            gate.unpaid(0, 0, FRAME).is_some(),
            gate.message_tokens(),
        )
    };
    assert_eq!(notes(&rig), (true, true, Some(2)));
    assert_eq!(rig.nak(0, 1056, 1), NakOutcome::Queued);
    rig.observer.push_send(SendResult::Sent {
        sent: 0,
        error: None,
    });
    let _ = rig.repair(&mut RepairBudget::default(), 2);
    assert_eq!(notes(&rig), (true, false, Some(1)));
    rig.finish();
}
