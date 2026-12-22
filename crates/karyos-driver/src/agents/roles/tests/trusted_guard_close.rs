// SPDX-License-Identifier: Apache-2.0

//! Regression tests for karyos#1483 (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, "Trusted sockets"): once a guard close
//! has taken effect on a trusted guarded publication, the closed incarnation
//! must emit no first send, no repair, and no control frame.
//!
//! Each test uses the production sender and receiver roles with default
//! `AgentConfig` intervals, stepped virtual time, and a `ScriptedSocket`
//! capturing every raw wire datagram by endpoint, destination, frame type,
//! and alias, paired with an equivalent open-guard positive control so no
//! assertion can pass vacuously.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use karyos_io::backend::InstanceId;
use karyos_io::sockets::OsSocket;
use karyos_io::sockets::endpoint::SocketsEndpoint;
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::network::{
    Alias, ChallengeBlock, Control, Datagram, Nak, NakReplyReason, Receiver, RspChallenge,
    RspRegister, RspSolicit, Rttm, RttmKind, classify,
};
use karyos_sys::applied_epoch::AppliedEpoch;
use karyos_sys::frame::Lane;
use karyos_sys::sync::Ordering;

use super::super::super::{AgentCommand, AgentConfig, AgentEvent, EndpointId, Half};
use super::{
    Halves, alias, encoded, event_ring, identity, intake, loopback, publication, sm_status,
};
use crate::sessions::register::{AddressRange, RegistrationAllowlist, RegistrationPolicy};

const ENDPOINT: EndpointId = EndpointId(1);
const T0: u64 = 1_000_000_000_000;
const RECEIVER_BOOT: [u64; 2] = [7, 8];
const LATE_BOOT: [u64; 2] = [9, 10];

fn destination() -> SocketAddr {
    "10.0.0.9:5000".parse().unwrap()
}

fn lan_policy() -> RegistrationPolicy {
    let range = AddressRange::new(IpAddr::from([10, 0, 0, 0]), 8).unwrap();
    RegistrationPolicy::new(RegistrationAllowlist::new(&[range]).unwrap(), true)
}

#[derive(Debug, Clone)]
struct WireFrame {
    endpoint: EndpointId,
    destination: SocketAddr,
    bytes: Vec<u8>,
}

impl WireFrame {
    fn control(&self) -> Option<Control> {
        match classify(&self.bytes) {
            Ok(Datagram::Control(control)) => Some(control),
            _ => None,
        }
    }

    fn control_alias(&self) -> Option<Alias> {
        match self.control()? {
            Control::SetupAnnounce(announce) => Some(announce.alias),
            Control::SetupAnswer(answer) => Some(answer.alias),
            Control::Challenge(challenge) => Some(challenge.alias),
            Control::Solicit(solicit) => Some(solicit.alias),
            Control::Status(status) => Some(status.alias),
            Control::Nak(nak) => Some(nak.alias),
            Control::NakReply(reply) => Some(reply.alias),
            Control::PathHeartbeat(heartbeat) => Some(heartbeat.alias),
            Control::Rttm(rttm) => Some(rttm.alias),
            Control::Register(_) | Control::Registration(_) | Control::Unbound(_) | _ => None,
        }
    }

    fn has_eos(&self) -> bool {
        use karyos_sys::receive::{ImageParams, Item, ValidatedDatagram};

        let Ok(Datagram::DataBatch(_) | Datagram::Heartbeat(_)) = classify(&self.bytes) else {
            return false;
        };
        let term = publication(self.endpoint).term;
        let Ok(term_length) = karyos_sys::sizing::TermLength::try_new(term.term_length) else {
            return false;
        };
        let Ok(params) = ImageParams::new(
            alias().session_id,
            alias().stream_id,
            1,
            term_length,
            term.mtu,
        ) else {
            return false;
        };
        let Ok(validated) = ValidatedDatagram::parse(&self.bytes, &params) else {
            return false;
        };
        validated.items().any(|item| match item {
            Item::Heartbeat(hb) => hb.flags().eos(),
            Item::Frame(frame) => frame.image_word0().flags().eos(),
        })
    }
}

struct GuardedHarness {
    config: AgentConfig,
    sender: super::super::SenderRole,
    receiver: super::super::ReceiverRole,
    halves: Halves,
    rx: Option<karyos_io::sockets::endpoint::SocketsRx<ScriptedSocket>>,
    frames: Arc<Mutex<Vec<WireFrame>>>,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<AppliedEpoch>,
    log: super::super::super::data::testing::TestLog,
}

impl GuardedHarness {
    fn new(config: AgentConfig, reliable: bool, dynamic: bool) -> Self {
        let (mut sender, mut receiver) = super::super::roles(&config).unwrap();
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let cell = Arc::new(AppliedEpoch::new());

        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
        let (mut path, log) = super::super::super::data::testing::outbound(
            ENDPOINT,
            alias(),
            destination(),
            publication(ENDPOINT).term,
            1,
            reliable,
        );
        if dynamic {
            path.set_registration(1, lan_policy()).unwrap();
        }
        let added = sender.command(AgentCommand::<OsSocket>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: publication(ENDPOINT),
            outbound: path,
            guard: Some(super::super::super::data::GuardSpec {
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
            }),
            roles: None,
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        let published = receiver.command(AgentCommand::<OsSocket>::AddPublishedAlias {
            reply: replies.reserve().unwrap(),
            endpoint: ENDPOINT,
            alias: alias(),
        });
        assert!(matches!(
            published,
            Some((_, AgentEvent::Configured { accepted: true, .. }))
        ));

        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let frames = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&frames);
        observer.set_send_hook(Box::new(move |route, datagrams| {
            let mut log = recorded.lock().unwrap();
            for datagram in datagrams {
                log.push(WireFrame {
                    endpoint: ENDPOINT,
                    destination: route.address(),
                    bytes: datagram.to_vec(),
                });
            }
        }));
        for _ in 0..512 {
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let instance = InstanceId::new(std::num::NonZeroU32::new(1).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, rx) = endpoint.split().unwrap();
        let halves = vec![(ENDPOINT, Half::Tx(Box::new(tx)))];

        Self {
            config,
            sender,
            receiver,
            halves,
            rx: Some(rx),
            frames,
            word,
            cell,
            log,
        }
    }

    /// Resets and reopens `ENDPOINT` through `SocketsEndpoint::reset` and
    /// `reopen`, advancing its `BackendEpoch` and running one duty cycle while
    /// the TX half is absent.
    fn reset_endpoint(
        &mut self,
        during_reset_at: u64,
    ) -> (
        karyos_io::backend::BackendEpoch,
        karyos_io::backend::BackendEpoch,
    ) {
        use karyos_io::backend::TxReport;

        let pos = self
            .halves
            .iter()
            .position(|(id, _)| *id == ENDPOINT)
            .unwrap();
        let (endpoint_id, Half::Tx(tx)) = self.halves.remove(pos) else {
            panic!("expected TX half for ENDPOINT");
        };
        let old_epoch = tx.capabilities().epoch;

        // Run one duty while the TX half is away, as during a real reset.
        self.duty(during_reset_at);

        let rx = self.rx.take().unwrap();
        let mut endpoint = SocketsEndpoint::join(*tx, rx).ok().unwrap();
        let mut report = TxReport::new();
        while endpoint.reset(&mut report).more {
            while report.pop_front().is_some() {}
        }
        while report.pop_front().is_some() {}
        let _ = endpoint.reopen(&loopback()).unwrap();
        let (new_tx, new_rx) = endpoint.split().unwrap();
        let new_epoch = new_tx.capabilities().epoch;
        assert!(
            new_epoch > old_epoch,
            "endpoint reset must advance BackendEpoch ({old_epoch:?} -> {new_epoch:?})"
        );

        self.halves.push((endpoint_id, Half::Tx(Box::new(new_tx))));
        self.rx = Some(new_rx);
        (old_epoch, new_epoch)
    }

    fn receive_control(&mut self, source: SocketAddr, control: &Control, now: u64) {
        let (events, _keep) = event_ring();
        let mut rx = intake(&mut self.receiver, &events, now);
        rx.bytes_in(source, &encoded(control));
    }

    fn duty(&mut self, now: u64) {
        let _ = self.sender.duty(&mut self.halves, now).unwrap();
    }

    fn establish(&mut self, now: u64) {
        let peer = destination();
        // Initial ANNOUNCE on the wire.
        self.duty(now);
        assert!(
            self.frames_since(0).iter().any(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && matches!(
                        frame.control(),
                        Some(Control::SetupAnnounce(announce)) if announce.alias == alias()
                    )
            }),
            "expected initial SETUP ANNOUNCE"
        );
        // Receiver CHALLENGE through ReceiverRole intake -> SenderRole ANSWER.
        let challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: RECEIVER_BOOT,
                nonce: [11, 12],
            },
        });
        let before_answer = self.frame_count();
        self.receive_control(peer, &challenge, now + 1);
        self.duty(now + 1);
        assert!(
            self.frames_since(before_answer).iter().any(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && matches!(
                        frame.control(),
                        Some(Control::SetupAnswer(answer)) if answer.alias == alias()
                    )
            }),
            "expected SETUP ANSWER"
        );
        // Receiver SM confirms the binding.
        let status = Control::Status(sm_status(RECEIVER_BOOT, 0));
        self.receive_control(peer, &status, now + 2);
        self.duty(now + 2);
        assert_eq!(self.sender.bound_receivers(alias()), vec![Some(1)]);
    }

    fn close_guard_effectively(&mut self, now: u64) {
        let closed = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
        assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
        self.duty(now);
        let applied = self.cell.try_read().unwrap();
        assert_eq!(
            applied.epoch, 3,
            "guard close must be effective before post-close assertions"
        );
    }

    /// Makes a guard close effective directly through `GuardGate::between_gates`
    /// without running `SenderRole::duty`, leaving `ControlRoutes::waiting`
    /// untouched so direct drain paths can be exercised.
    fn close_guard_directly(&mut self) {
        let closed = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
        assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
        let outbound = self
            .sender
            .publications
            .iter_mut()
            .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
            .unwrap();
        let gate = outbound.guard_gate_mut().unwrap();
        gate.between_gates();
        assert!(gate.guard_closed());
        let applied = self.cell.try_read().unwrap();
        assert_eq!(
            applied.epoch, 3,
            "direct guard close must publish applied epoch 3"
        );
        assert_eq!(applied.in_flight, 0);
    }

    fn frame_count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    fn frames_since(&self, start: usize) -> Vec<WireFrame> {
        self.frames.lock().unwrap()[start..].to_vec()
    }
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): when the last
/// receiver binding of a trusted guarded publication expires after an
/// effective guard close, `SenderRole::duty` must not re-announce past
/// `setup_interval`. The open-guard positive control proves the same
/// stepped timeline expires the binding and re-announces when open.
#[test]
fn a_closed_trusted_guarded_publication_does_not_reannounce_when_its_last_binding_expires() {
    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        harness.establish(T0);

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Step past the confirmed binding lifetime and several setup intervals.
        let expired_at = close_at + harness.config.image_liveness_timeout + 1;
        let setup_interval = harness.config.setup_interval;
        for step in 0..4u64 {
            harness.duty(expired_at + step * setup_interval);
        }

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        assert!(
            harness.sender.bound_receivers(alias()).is_empty(),
            "last binding must expire"
        );
        assert_eq!(
            after_counters.bindings_expired,
            quiet_counters.bindings_expired + 1,
            "binding expiry must be recorded"
        );

        let announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && matches!(
                        frame.control(),
                        Some(Control::SetupAnnounce(announce)) if announce.alias == alias()
                    )
            })
            .collect();

        if close_guard {
            assert!(
                announces.is_empty() && after_frames.is_empty(),
                "no control frame may leave after effective guard close; got {after_frames:?}"
            );
            assert_eq!(
                after_counters.sent, quiet_counters.sent,
                "sender.sent must not advance after effective guard close"
            );
            assert_eq!(
                after_counters.heartbeats_sent,
                quiet_counters.heartbeats_sent
            );
            assert_eq!(
                after_counters.path_heartbeats_sent,
                quiet_counters.path_heartbeats_sent
            );
        } else {
            assert!(
                !announces.is_empty(),
                "open-guard control must re-announce after last binding expires"
            );
            assert!(
                after_counters.sent > quiet_counters.sent,
                "open-guard control must advance sender.sent"
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after an effective
/// guard close on a trusted guarded publication, a late valid CHALLENGE
/// must be refused with no SETUP ANSWER emitted and no new binding created.
/// The open-guard positive control confirms the same CHALLENGE binds and
/// emits SETUP ANSWER while the guard is open.
#[test]
fn a_closed_trusted_guarded_publication_refuses_late_challenge() {
    assert_late_setup_trigger(false, false);
    assert_late_setup_trigger(true, false);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after an effective
/// guard close on a trusted guarded publication, a late valid SOLICIT must
/// be refused with no SETUP ANSWER emitted and no new binding created. The
/// open-guard positive control confirms the same SOLICIT binds and emits
/// SETUP ANSWER while the guard is open.
#[test]
fn a_closed_trusted_guarded_publication_refuses_late_solicit() {
    assert_late_setup_trigger(false, true);
    assert_late_setup_trigger(true, true);
}

fn assert_late_setup_trigger(close_guard: bool, use_solicit: bool) {
    let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
    harness.establish(T0);

    let close_at = T0 + 10;
    if close_guard {
        harness.close_guard_effectively(close_at);
    } else {
        harness.duty(close_at);
    }

    let quiet_frames = harness.frame_count();
    let quiet_counters = harness.sender.counters();
    let bindings_before = harness.sender.bound_receivers(alias());

    let trigger = if use_solicit {
        Control::Solicit(RspSolicit {
            alias: alias(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [21, 22],
            },
        })
    } else {
        Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [21, 22],
            },
        })
    };

    let late_at = close_at + 10;
    harness.receive_control(destination(), &trigger, late_at);
    harness.duty(late_at);

    let after_frames = harness.frames_since(quiet_frames);
    let after_counters = harness.sender.counters();
    let bindings_after = harness.sender.bound_receivers(alias());
    let answers: Vec<_> = after_frames
        .iter()
        .filter(|frame| {
            frame.endpoint == ENDPOINT
                && frame.destination == destination()
                && matches!(
                    frame.control(),
                    Some(Control::SetupAnswer(answer)) if answer.alias == alias()
                )
        })
        .collect();

    if close_guard {
        assert!(
            answers.is_empty() && after_frames.is_empty(),
            "closed guard must emit no SETUP ANSWER (solicit={use_solicit}): {after_frames:?}"
        );
        assert_eq!(
            after_counters.sent, quiet_counters.sent,
            "sender.sent must not advance (solicit={use_solicit})"
        );
        assert_eq!(
            bindings_after, bindings_before,
            "closed guard must not bind a late receiver (solicit={use_solicit})"
        );
        assert_eq!(
            after_counters.refused,
            quiet_counters.refused + 1,
            "late trigger must be counted as refused (solicit={use_solicit})"
        );
    } else {
        assert_eq!(
            answers.len(),
            1,
            "open-guard control must emit one SETUP ANSWER (solicit={use_solicit})"
        );
        assert_eq!(
            after_counters.sent,
            quiet_counters.sent + 1,
            "open-guard control must advance sender.sent (solicit={use_solicit})"
        );
        assert_eq!(
            bindings_after.len(),
            bindings_before.len() + 1,
            "open-guard control must create a new binding (solicit={use_solicit})"
        );
    }
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): a SETUP ANNOUNCE
/// queued in `ControlRoutes::waiting` before a guard close takes effect
/// must be purged and never drained onto the wire once the control route
/// unblocks. The open-guard positive control verifies the same waiting
/// ANNOUNCE does drain and transmit when the guard stays open.
#[test]
fn a_closed_trusted_guarded_publication_purges_waiting_announces() {
    let run = |close_guard: bool| {
        let config = AgentConfig {
            control_routes: 1,
            ..AgentConfig::default()
        };
        let mut harness = GuardedHarness::new(config, true, false);
        let peer = destination();
        // Fill the cached control route table with closing entries so the
        // guarded publication's own ANNOUNCE enters `ControlRoutes::waiting`.
        let unrelated_alias = Alias {
            session_id: 99,
            stream_id: 100,
        };
        let unrelated_dest = |port: u16| SocketAddr::from(([10, 0, 0, 50], port));
        let unrelated_control = Control::Challenge(RspChallenge {
            alias: unrelated_alias,
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [31, 32],
            },
        });
        let _ = harness.sender.send(
            &mut harness.halves,
            ENDPOINT,
            unrelated_dest(5000),
            &unrelated_control,
        );
        let slot = harness
            .sender
            .routes
            .iter()
            .position(|slot| slot.endpoint == Some(ENDPOINT))
            .unwrap();
        harness.sender.routes[slot].routes.hold_closes = true;
        for port in 5001..5006 {
            let _ = harness.sender.send(
                &mut harness.halves,
                ENDPOINT,
                unrelated_dest(port),
                &unrelated_control,
            );
        }
        assert!(
            harness.sender.counters().blocked_other >= 1,
            "route cache must be full of closing entries"
        );
        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            0,
            "only the guarded publication's ANNOUNCE should enter waiting"
        );

        // Duty emits the guarded publication's initial ANNOUNCE via
        // `send_or_wait`, which queues it in `waiting` while closes are held.
        harness.duty(T0);
        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            1,
            "guarded publication ANNOUNCE must be queued in waiting"
        );

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        // Release the held close and send an unrelated control on the same
        // endpoint to drive `send_waiting`.
        harness.sender.routes[slot].routes.hold_closes = false;
        let _ = harness.sender.send(
            &mut harness.halves,
            ENDPOINT,
            unrelated_dest(5000),
            &unrelated_control,
        );

        let after_frames = harness.frames_since(quiet_frames);
        let guarded_announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && frame.control_alias() == Some(alias())
            })
            .collect();
        let unrelated_sent = after_frames
            .iter()
            .any(|frame| frame.control_alias() == Some(unrelated_alias));
        assert!(
            unrelated_sent,
            "unrelated control must transmit to prove waiting queue was drained"
        );

        if close_guard {
            assert!(
                guarded_announces.is_empty(),
                "queued ANNOUNCE for closed guarded publication must not drain: {guarded_announces:?}"
            );
            assert_eq!(
                harness.sender.routes[slot].routes.waiting(),
                0,
                "waiting queue must be empty"
            );
        } else {
            assert_eq!(
                guarded_announces.len(),
                1,
                "open-guard control must drain its queued ANNOUNCE"
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after an effective
/// guard close on a trusted guarded publication, an RTTM REQUEST from a
/// still-bound receiver must not elicit an RTTM REPLY. The open-guard
/// positive control proves the same request receives an RTTM REPLY.
#[test]
fn a_closed_trusted_guarded_publication_does_not_reply_to_rttm() {
    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        harness.establish(T0);

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        let request = Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            probe_id: 77,
            kind: RttmKind::Request,
        });
        let at = close_at + 10;
        harness.receive_control(destination(), &request, at);
        harness.duty(at);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let replies: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == destination()
                    && matches!(
                        frame.control(),
                        Some(Control::Rttm(rttm))
                            if rttm.alias == alias() && matches!(rttm.kind, RttmKind::Reply { .. })
                    )
            })
            .collect();

        if close_guard {
            assert!(
                replies.is_empty() && after_frames.is_empty(),
                "closed guard must emit no RTTM REPLY: {after_frames:?}"
            );
            assert_eq!(after_counters.rttm_replied, quiet_counters.rttm_replied);
            assert_eq!(after_counters.sent, quiet_counters.sent);
        } else {
            assert_eq!(
                replies.len(),
                1,
                "open-guard control must emit one RTTM REPLY"
            );
            assert_eq!(after_counters.rttm_replied, quiet_counters.rttm_replied + 1);
            assert_eq!(after_counters.sent, quiet_counters.sent + 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after an effective
/// guard close on a reliable trusted guarded publication, a NAK from a
/// still-bound receiver must not be admitted and must not emit a NAK REPLY
/// error control. The open-guard positive control proves the same out-of-range
/// NAK produces a `RangeInvalid` NAK REPLY while open.
#[test]
fn a_closed_trusted_guarded_publication_does_not_emit_nak_reply() {
    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        harness.establish(T0);

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Beyond what was sent (position 0): triggers admission `RangeInvalid`
        // `NakReply` when the publication is open.
        let nak = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start: 4096,
                length: 1056,
            },
        });
        let at = close_at + 10;
        harness.receive_control(destination(), &nak, at);
        harness.duty(at);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let replies: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == destination()
                    && matches!(
                        frame.control(),
                        Some(Control::NakReply(reply))
                            if reply.alias == alias()
                                && reply.reason == NakReplyReason::RangeInvalid
                    )
            })
            .collect();

        if close_guard {
            assert!(
                replies.is_empty() && after_frames.is_empty(),
                "closed guard must emit no NAK REPLY: {after_frames:?}"
            );
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies);
            assert_eq!(after_counters.naks, quiet_counters.naks);
            assert_eq!(after_counters.sent, quiet_counters.sent);
        } else {
            assert_eq!(
                replies.len(),
                1,
                "open-guard control must emit one RangeInvalid NAK REPLY"
            );
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies + 1);
            assert_eq!(after_counters.naks, quiet_counters.naks + 1);
            assert_eq!(after_counters.sent, quiet_counters.sent + 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after an effective
/// guard close on a dynamic trusted guarded publication, a valid REGISTER
/// must not elicit a SETUP ANNOUNCE or ERR REGISTRATION reply. The
/// open-guard positive control proves the same REGISTER elicits a SETUP
/// ANNOUNCE to the registrant while open.
#[test]
fn a_closed_trusted_dynamic_guarded_publication_refuses_register() {
    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, true);
        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        let registrant: SocketAddr = "10.0.0.12:5000".parse().unwrap();
        let register = Control::Register(RspRegister {
            stream_id: alias().stream_id,
            receiver: Receiver {
                receiver_boot_id: LATE_BOOT,
                receiver_id: 2,
            },
        });
        let at = close_at + 10;
        harness.receive_control(registrant, &register, at);
        harness.duty(at);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == registrant
                    && matches!(
                        frame.control(),
                        Some(Control::SetupAnnounce(announce)) if announce.alias == alias()
                    )
            })
            .collect();

        if close_guard {
            assert!(
                announces.is_empty() && after_frames.is_empty(),
                "closed guard must emit no REGISTER reply: {after_frames:?}"
            );
            assert_eq!(after_counters.sent, quiet_counters.sent);
        } else {
            assert_eq!(
                announces.len(),
                1,
                "open-guard control must reply to REGISTER with SETUP ANNOUNCE"
            );
            assert_eq!(after_counters.sent, quiet_counters.sent + 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): closing one guarded
/// publication must not silence an unaffected sibling alias sharing the same
/// endpoint and destination route.
#[test]
fn a_closed_guarded_publication_does_not_silence_a_sibling_alias_on_the_same_route() {
    let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
    let peer = destination();

    // Add a sibling guarded publication with its own open guard on the same
    // endpoint and destination route.
    let sibling_alias = Alias {
        session_id: alias().session_id,
        stream_id: alias().stream_id + 1,
    };
    let sibling_identity = karyos_protocol::network::Identity {
        driver_id: identity().driver_id,
        registration_id: identity().registration_id + 1,
        incarnation: 1,
    };
    let mut sibling_pub = publication(ENDPOINT);
    sibling_pub.alias = sibling_alias;
    sibling_pub.identity = sibling_identity;

    let sibling_word = Arc::new(karyos_client::HeapWords::zeroed(1));
    sibling_word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(
        karyos_sys::guard::reopen(&sibling_word.words()[0], 1),
        Ok(2)
    );
    let sibling_cell = Arc::new(AppliedEpoch::new());

    let (replies, _keep) =
        super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
    let (sibling_path, _sibling_log) = super::super::super::data::testing::outbound(
        ENDPOINT,
        sibling_alias,
        peer,
        sibling_pub.term,
        1,
        true,
    );
    let added = harness
        .sender
        .command(AgentCommand::<OsSocket>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: sibling_pub,
            outbound: sibling_path,
            guard: Some(super::super::super::data::GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&sibling_word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&sibling_cell),
                epoch: 2,
                empty_since: None,
                rate: None,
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
    let published = harness
        .receiver
        .command(AgentCommand::<OsSocket>::AddPublishedAlias {
            reply: replies.reserve().unwrap(),
            endpoint: ENDPOINT,
            alias: sibling_alias,
        });
    assert!(matches!(
        published,
        Some((_, AgentEvent::Configured { accepted: true, .. }))
    ));

    // Establish both publications on the shared route.
    harness.establish(T0);
    let sibling_challenge = Control::Challenge(RspChallenge {
        alias: sibling_alias,
        identity: sibling_identity,
        challenge: ChallengeBlock {
            receiver_boot_id: RECEIVER_BOOT,
            nonce: [41, 42],
        },
    });
    harness.receive_control(peer, &sibling_challenge, T0 + 3);
    harness.duty(T0 + 3);
    let mut sibling_sm = sm_status(RECEIVER_BOOT, 0);
    sibling_sm.alias = sibling_alias;
    sibling_sm.identity = sibling_identity;
    harness.receive_control(peer, &Control::Status(sibling_sm), T0 + 4);
    harness.duty(T0 + 4);
    assert_eq!(harness.sender.bound_receivers(sibling_alias), vec![Some(1)]);

    // Close only the primary publication's guard effectively.
    let close_at = T0 + 10;
    harness.close_guard_effectively(close_at);

    // Late CHALLENGE, RTTM REQUEST, and out-of-range NAK for both aliases:
    // closed primary emits nothing; open sibling answers all three.
    let quiet_frames = harness.frame_count();
    let at = close_at + 10;
    let primary_late_challenge = Control::Challenge(RspChallenge {
        alias: alias(),
        identity: identity(),
        challenge: ChallengeBlock {
            receiver_boot_id: LATE_BOOT,
            nonce: [51, 52],
        },
    });
    let sibling_late_challenge = Control::Challenge(RspChallenge {
        alias: sibling_alias,
        identity: sibling_identity,
        challenge: ChallengeBlock {
            receiver_boot_id: LATE_BOOT,
            nonce: [53, 54],
        },
    });
    let primary_rttm = Control::Rttm(Rttm {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        probe_id: 88,
        kind: RttmKind::Request,
    });
    let sibling_rttm = Control::Rttm(Rttm {
        alias: sibling_alias,
        identity: sibling_identity,
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        probe_id: 89,
        kind: RttmKind::Request,
    });
    let primary_nak = Control::Nak(Nak {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        range: karyos_protocol::network::NakRange {
            lane: Lane::ZERO,
            start: 4096,
            length: 1056,
        },
    });
    let sibling_nak = Control::Nak(Nak {
        alias: sibling_alias,
        identity: sibling_identity,
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        range: karyos_protocol::network::NakRange {
            lane: Lane::ZERO,
            start: 4096,
            length: 1056,
        },
    });

    for control in [
        &primary_late_challenge,
        &sibling_late_challenge,
        &primary_rttm,
        &sibling_rttm,
        &primary_nak,
        &sibling_nak,
    ] {
        harness.receive_control(peer, control, at);
    }
    harness.duty(at);

    let after_frames = harness.frames_since(quiet_frames);
    let primary_frames: Vec<_> = after_frames
        .iter()
        .filter(|frame| frame.control_alias() == Some(alias()))
        .collect();
    assert!(
        primary_frames.is_empty(),
        "closed primary must emit no control frames: {primary_frames:?}"
    );
    assert!(
        after_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::SetupAnswer(answer)) if answer.alias == sibling_alias
        )),
        "open sibling must emit SETUP ANSWER"
    );
    assert!(
        after_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::Rttm(rttm))
                if rttm.alias == sibling_alias && matches!(rttm.kind, RttmKind::Reply { .. })
        )),
        "open sibling must emit RTTM REPLY"
    );
    assert!(
        after_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::NakReply(reply))
                if reply.alias == sibling_alias && reply.reason == NakReplyReason::RangeInvalid
        )),
        "open sibling must emit NAK REPLY"
    );

    // Step past liveness expiry: only the open sibling re-announces.
    let before_expiry = harness.frame_count();
    let expired_at = at + harness.config.image_liveness_timeout + 1;
    let setup_interval = harness.config.setup_interval;
    for step in 0..3u64 {
        harness.duty(expired_at + step * setup_interval);
    }
    let expiry_frames = harness.frames_since(before_expiry);
    assert!(
        expiry_frames
            .iter()
            .all(|frame| frame.control_alias() != Some(alias())),
        "closed primary must not re-announce after binding expiry"
    );
    assert!(
        expiry_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::SetupAnnounce(announce)) if announce.alias == sibling_alias
        )),
        "open sibling must re-announce after binding expiry"
    );
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): after a closed guarded
/// publication is removed and the guard is reopened, a newly added
/// incarnation sharing the same endpoint, destination route, and alias
/// resumes normal control emission.
#[test]
fn a_reopened_incarnation_on_the_same_route_and_alias_resumes_controls() {
    let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
    let peer = destination();
    harness.establish(T0);

    let close_at = T0 + 10;
    harness.close_guard_effectively(close_at);

    // Confirm the closed incarnation refuses a late CHALLENGE.
    let quiet_frames = harness.frame_count();
    let late_challenge = Control::Challenge(RspChallenge {
        alias: alias(),
        identity: identity(),
        challenge: ChallengeBlock {
            receiver_boot_id: LATE_BOOT,
            nonce: [61, 62],
        },
    });
    harness.receive_control(peer, &late_challenge, close_at + 5);
    harness.duty(close_at + 5);
    assert!(
        harness.frames_since(quiet_frames).is_empty(),
        "closed incarnation must stay silent before removal"
    );

    // Remove the closed incarnation, reopen the guard to epoch 4, and add a
    // fresh incarnation on the same endpoint, destination, and alias.
    let (replies, _keep) =
        super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
    let removed = harness
        .sender
        .command(AgentCommand::<OsSocket>::RemoveSenderSession {
            reply: replies.reserve().unwrap(),
            endpoint: ENDPOINT,
            alias: alias(),
            registration: identity().registration_id,
        });
    assert!(matches!(
        removed,
        Some((_, AgentEvent::PublicationRemoved { .. }))
    ));

    assert_eq!(
        karyos_sys::guard::reopen(&harness.word.words()[0], 3),
        Ok(4)
    );
    let reopened_cell = Arc::new(AppliedEpoch::new());
    let mut reopened_pub = publication(ENDPOINT);
    reopened_pub.identity.incarnation = 2;
    let (reopened_path, _reopened_log) = super::super::super::data::testing::outbound(
        ENDPOINT,
        alias(),
        peer,
        reopened_pub.term,
        1,
        true,
    );
    let added = harness
        .sender
        .command(AgentCommand::<OsSocket>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: reopened_pub,
            outbound: reopened_path,
            guard: Some(super::super::super::data::GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&harness.word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&reopened_cell),
                epoch: 4,
                empty_since: None,
                rate: None,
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

    // The reopened incarnation announces, answers CHALLENGE, and replies to
    // RTTM and out-of-range NAK.
    let reopen_at = close_at + 20;
    let before_announce = harness.frame_count();
    harness.duty(reopen_at);
    assert!(
        harness.frames_since(before_announce).iter().any(|frame| {
            frame.endpoint == ENDPOINT
                && frame.destination == peer
                && matches!(
                    frame.control(),
                    Some(Control::SetupAnnounce(announce))
                        if announce.alias == alias()
                            && announce.identity == reopened_pub.identity
                )
        }),
        "reopened incarnation must emit SETUP ANNOUNCE"
    );

    let before_answer = harness.frame_count();
    let reopened_challenge = Control::Challenge(RspChallenge {
        alias: alias(),
        identity: reopened_pub.identity,
        challenge: ChallengeBlock {
            receiver_boot_id: RECEIVER_BOOT,
            nonce: [71, 72],
        },
    });
    harness.receive_control(peer, &reopened_challenge, reopen_at + 1);
    harness.duty(reopen_at + 1);
    assert!(
        harness.frames_since(before_answer).iter().any(|frame| {
            frame.endpoint == ENDPOINT
                && frame.destination == peer
                && matches!(
                    frame.control(),
                    Some(Control::SetupAnswer(answer))
                        if answer.alias == alias()
                            && answer.identity == reopened_pub.identity
                )
        }),
        "reopened incarnation must emit SETUP ANSWER"
    );

    let mut reopened_sm = sm_status(RECEIVER_BOOT, 0);
    reopened_sm.identity = reopened_pub.identity;
    harness.receive_control(peer, &Control::Status(reopened_sm), reopen_at + 2);
    harness.duty(reopen_at + 2);
    assert_eq!(harness.sender.bound_receivers(alias()), vec![Some(1)]);

    let before_controls = harness.frame_count();
    let reopened_rttm = Control::Rttm(Rttm {
        alias: alias(),
        identity: reopened_pub.identity,
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        probe_id: 91,
        kind: RttmKind::Request,
    });
    let reopened_nak = Control::Nak(Nak {
        alias: alias(),
        identity: reopened_pub.identity,
        receiver: Receiver {
            receiver_boot_id: RECEIVER_BOOT,
            receiver_id: 1,
        },
        range: karyos_protocol::network::NakRange {
            lane: Lane::ZERO,
            start: 4096,
            length: 1056,
        },
    });
    harness.receive_control(peer, &reopened_rttm, reopen_at + 3);
    harness.receive_control(peer, &reopened_nak, reopen_at + 3);
    harness.duty(reopen_at + 3);
    let control_frames = harness.frames_since(before_controls);
    assert!(
        control_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::Rttm(rttm))
                if rttm.alias == alias()
                    && rttm.identity == reopened_pub.identity
                    && matches!(rttm.kind, RttmKind::Reply { .. })
        )),
        "reopened incarnation must emit RTTM REPLY"
    );
    assert!(
        control_frames.iter().any(|frame| matches!(
            frame.control(),
            Some(Control::NakReply(reply))
                if reply.alias == alias()
                    && reply.identity == reopened_pub.identity
                    && reply.reason == NakReplyReason::RangeInvalid
        )),
        "reopened incarnation must emit NAK REPLY"
    );
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): when lane 0 has already
/// latched `AbortCause::Fault` before a real guard close takes effect with no
/// work in flight, late RTTM, late CHALLENGE, and binding expiry must still
/// emit no control frames, while preserving fault provenance. The fault-only
/// control (guard stays open) proves the same triggers still emit controls
/// when no guard close was observed.
#[test]
fn a_faulted_lane_still_silences_controls_after_effective_guard_close() {
    use crate::guard_gate::AbortCause;
    use karyos_io::backend::{
        Authority, BackendEpoch, Exposure, GateDecision, RouteId, SenderGate, SenderToken,
    };
    use karyos_io::lanes::LaneGate;

    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        let peer = destination();
        harness.establish(T0);

        // Latch `GuardGate::fault(Some(0))` via a contradicted exposure on
        // lane 0 with nothing staged (zero in-flight).
        {
            let outbound = harness
                .sender
                .publications
                .iter_mut()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate_mut().unwrap();
            gate.flushing(0);
            let tokens = [SenderToken::new(999)];
            let lengths = [64u16];
            let exposure = Exposure {
                authority: Authority::FIRST,
                route: RouteId::new(BackendEpoch::FIRST, 0, core::num::NonZeroU32::MIN),
                epoch: BackendEpoch::FIRST,
                tokens: &tokens,
                lengths: &lengths,
            };
            assert_eq!(gate.check(&exposure), GateDecision::Deny);
            assert_eq!(gate.abort_cause(0), Some(AbortCause::Fault));
            assert_eq!(gate.applied_epoch(), 0);
            assert_eq!(gate.in_flight(), Some(0));
        }

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
            let applied = harness.cell.try_read().unwrap();
            assert_eq!(applied.epoch, 3);
            assert_eq!(applied.in_flight, 0);
        } else {
            harness.duty(close_at);
            assert_eq!(harness.cell.try_read().unwrap().epoch, 0);
        }

        // Fault provenance on lane 0 must remain intact either way.
        {
            let outbound = harness
                .sender
                .publications
                .iter()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate().unwrap();
            assert_eq!(gate.abort_cause(0), Some(AbortCause::Fault));
            assert_eq!(gate.applied_epoch(), if close_guard { 3 } else { 0 });
            assert_eq!(gate.in_flight(), Some(0));
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Late RTTM REQUEST and late CHALLENGE.
        let rttm = Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            probe_id: 101,
            kind: RttmKind::Request,
        });
        let late_challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [81, 82],
            },
        });
        let at = close_at + 10;
        harness.receive_control(peer, &rttm, at);
        harness.receive_control(peer, &late_challenge, at);
        harness.duty(at);

        let after_late = harness.frames_since(quiet_frames);
        let after_late_counters = harness.sender.counters();

        // Step past binding expiry and several setup intervals.
        let before_expiry = harness.frame_count();
        let expired_at = at + harness.config.image_liveness_timeout + 1;
        let setup_interval = harness.config.setup_interval;
        for step in 0..3u64 {
            harness.duty(expired_at + step * setup_interval);
        }
        let expiry_frames = harness.frames_since(before_expiry);

        if close_guard {
            assert!(
                after_late.is_empty(),
                "faulted lane after effective guard close must emit no RTTM/CHALLENGE control; got {after_late:?}"
            );
            assert!(
                expiry_frames.is_empty(),
                "faulted lane after effective guard close must not re-announce on expiry; got {expiry_frames:?}"
            );
            assert_eq!(after_late_counters.sent, quiet_counters.sent);
            assert_eq!(
                after_late_counters.rttm_replied,
                quiet_counters.rttm_replied
            );
        } else {
            assert!(
                after_late.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::Rttm(r))
                        if r.alias == alias() && matches!(r.kind, RttmKind::Reply { .. })
                )),
                "fault-only open-guard control must still emit RTTM REPLY"
            );
            assert!(
                after_late.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::SetupAnswer(a)) if a.alias == alias()
                )),
                "fault-only open-guard control must still emit SETUP ANSWER"
            );
            assert!(
                expiry_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::SetupAnnounce(a)) if a.alias == alias()
                )),
                "fault-only open-guard control must still re-announce after binding expiry"
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): a corrupt guard word
/// must fail closed and silence all sender controls without inventing an
/// applied epoch, both with and without a prior lane fault.
#[test]
fn a_corrupt_guard_word_fails_closed_without_inventing_an_epoch() {
    use crate::guard_gate::AbortCause;
    use karyos_io::backend::{
        Authority, BackendEpoch, Exposure, GateDecision, RouteId, SenderGate, SenderToken,
    };
    use karyos_io::lanes::LaneGate;

    let run = |prior_fault: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        let peer = destination();
        harness.establish(T0);

        if prior_fault {
            let outbound = harness
                .sender
                .publications
                .iter_mut()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate_mut().unwrap();
            gate.flushing(0);
            let tokens = [SenderToken::new(999)];
            let lengths = [64u16];
            let exposure = Exposure {
                authority: Authority::FIRST,
                route: RouteId::new(BackendEpoch::FIRST, 0, core::num::NonZeroU32::MIN),
                epoch: BackendEpoch::FIRST,
                tokens: &tokens,
                lengths: &lengths,
            };
            assert_eq!(gate.check(&exposure), GateDecision::Deny);
            assert_eq!(gate.abort_cause(0), Some(AbortCause::Fault));
        }

        // Write a corrupt guard word (epoch 0 breaks the guard encoding).
        harness.word.words()[0].store(0, Ordering::Release);
        let close_at = T0 + 10;
        harness.duty(close_at);

        {
            let outbound = harness
                .sender
                .publications
                .iter()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate().unwrap();
            assert!(gate.guard_closed(), "corrupt guard word must fail closed");
            assert_eq!(
                gate.applied_epoch(),
                0,
                "corrupt guard word must not invent an applied epoch"
            );
            assert!(gate.counts().corrupt >= 1);
            assert_eq!(
                gate.abort_cause(0),
                Some(if prior_fault {
                    AbortCause::Fault
                } else {
                    AbortCause::Guard
                })
            );
        }
        assert_eq!(harness.cell.try_read().unwrap().epoch, 0);

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        let rttm = Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            probe_id: 102,
            kind: RttmKind::Request,
        });
        let late_challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [83, 84],
            },
        });
        let at = close_at + 10;
        harness.receive_control(peer, &rttm, at);
        harness.receive_control(peer, &late_challenge, at);
        harness.duty(at);

        let expired_at = at + harness.config.image_liveness_timeout + 1;
        let setup_interval = harness.config.setup_interval;
        for step in 0..3u64 {
            harness.duty(expired_at + step * setup_interval);
        }

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        assert!(
            after_frames.is_empty(),
            "corrupt guard word (prior_fault={prior_fault}) must emit no control; got {after_frames:?}"
        );
        assert_eq!(after_counters.sent, quiet_counters.sent);
        assert_eq!(after_counters.rttm_replied, quiet_counters.rttm_replied);
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): repair jobs already
/// queued before an effective guard close must be cancelled without emitting
/// either repair DATA or step-8 NAK REPLY errors. The open-guard positive
/// control proves the same queued jobs emit both a repair DATA frame and a
/// `RangeInvalid` NAK REPLY when the guard stays open.
#[test]
fn a_closed_trusted_guarded_publication_cancels_queued_repairs_without_data_or_nak_reply() {
    use karyos_sys::log_buffer::AppendOptions;

    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        let peer = destination();
        harness.establish(T0);

        // Append two 1000-byte frames (each 1056 bytes aligned in the term)
        // and send them on the wire so the repair path knows their range.
        for byte in [1u8, 2u8] {
            let _ = harness.log.publications[0]
                .append(&[byte; 1000], AppendOptions::default())
                .unwrap();
        }
        let before_first = harness.frame_count();
        harness.duty(T0 + 5);
        let first_data = harness
            .frames_since(before_first)
            .iter()
            .filter(|frame| matches!(classify(&frame.bytes), Ok(Datagram::DataBatch(_))))
            .count();
        assert!(
            first_data >= 1,
            "first sends must transmit DATA before queueing repairs"
        );

        // Hold repair serving so both NAKs are admitted and queued before
        // the guard closes: one valid range (will serve repair DATA) and one
        // misaligned offset inside the sent range (will emit step-8 NAK REPLY).
        let saved_budget = harness.sender.repair.budget;
        harness.sender.repair.budget.loads = 0;

        let valid_nak = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start: 0,
                length: 1056,
            },
        });
        let misaligned_nak = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start: 32,
                length: 1024,
            },
        });
        harness.receive_control(peer, &valid_nak, T0 + 8);
        harness.receive_control(peer, &misaligned_nak, T0 + 8);
        harness.duty(T0 + 8);
        assert_eq!(harness.sender.counters().naks, 2);
        assert_eq!(harness.sender.counters().repairs, 0);
        assert_eq!(harness.sender.counters().nak_replies, 0);

        // Apply the guard close while both repair jobs are queued.
        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Restore repair budget and run duty so queued jobs are either
        // cancelled (closed) or served (open).
        harness.sender.repair.budget = saved_budget;
        harness.duty(close_at + 2);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let repair_data = after_frames
            .iter()
            .filter(|frame| matches!(classify(&frame.bytes), Ok(Datagram::DataBatch(_))))
            .count();
        let nak_replies = after_frames
            .iter()
            .filter(|frame| {
                matches!(
                    frame.control(),
                    Some(Control::NakReply(reply))
                        if reply.alias == alias() && reply.reason == NakReplyReason::RangeInvalid
                )
            })
            .count();

        if close_guard {
            assert!(
                after_frames.is_empty(),
                "queued repairs at guard close must emit neither repair DATA nor NAK REPLY; got {after_frames:?}"
            );
            assert_eq!(after_counters.repairs, quiet_counters.repairs);
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies);
            assert!(
                after_counters.repairs_cancelled >= quiet_counters.repairs_cancelled + 2,
                "both queued repair jobs must be cancelled"
            );
        } else {
            assert_eq!(
                repair_data, 1,
                "open-guard control must serve the queued valid repair DATA"
            );
            assert_eq!(
                nak_replies, 1,
                "open-guard control must emit the queued step-8 RangeInvalid NAK REPLY"
            );
            assert_eq!(after_counters.repairs, quiet_counters.repairs + 1);
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies + 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): a pending dynamic
/// registrant's first SM arriving after an effective guard close must be
/// refused silently without admitting the registrant or emitting
/// `ERR REGISTRATION`, both when capacity is available and when the dynamic
/// publication is already full. Open-guard positive controls prove the same
/// SM joins when capacity is available and emits `ERR REGISTRATION` (`Full`)
/// when the publication is full.
#[test]
fn a_closed_trusted_dynamic_guarded_publication_refuses_pending_registrants_first_sm() {
    use karyos_protocol::network::RegistrationReason;

    let run = |full_case: bool, close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, true);
        let reg_a: SocketAddr = "10.0.0.12:5000".parse().unwrap();
        let reg_b: SocketAddr = "10.0.0.13:5000".parse().unwrap();
        let boot_a = [21u64, 22];
        let boot_b = [31u64, 32];

        let register_and_challenge =
            |h: &mut GuardedHarness, addr: SocketAddr, boot: [u64; 2], id: u64, at: u64| {
                let reg = Control::Register(RspRegister {
                    stream_id: alias().stream_id,
                    receiver: Receiver {
                        receiver_boot_id: boot,
                        receiver_id: id,
                    },
                });
                let before_ann = h.frame_count();
                h.receive_control(addr, &reg, at);
                h.duty(at);
                assert!(
                    h.frames_since(before_ann).iter().any(|frame| {
                        frame.destination == addr
                            && matches!(
                                frame.control(),
                                Some(Control::SetupAnnounce(a)) if a.alias == alias()
                            )
                    }),
                    "registrant must receive SETUP ANNOUNCE before close"
                );
                let challenge = Control::Challenge(RspChallenge {
                    alias: alias(),
                    identity: identity(),
                    challenge: ChallengeBlock {
                        receiver_boot_id: boot,
                        nonce: [id, id + 1],
                    },
                });
                let before_ans = h.frame_count();
                h.receive_control(addr, &challenge, at + 1);
                h.duty(at + 1);
                assert!(
                    h.frames_since(before_ans).iter().any(|frame| {
                        frame.destination == addr
                            && matches!(
                                frame.control(),
                                Some(Control::SetupAnswer(a)) if a.alias == alias()
                            )
                    }),
                    "registrant must receive SETUP ANSWER before close"
                );
            };

        // Put registrant A into the pending (answered, awaiting first SM) state.
        register_and_challenge(&mut harness, reg_a, boot_a, 2, T0);

        let (target_addr, target_boot, target_id) = if full_case {
            // Also put registrant B into pending while the 1 slot is still free,
            // then confirm registrant A so the publication is full (1/1).
            register_and_challenge(&mut harness, reg_b, boot_b, 3, T0 + 2);
            let mut sm_a = sm_status(boot_a, 0);
            sm_a.receiver.receiver_id = 2;
            harness.receive_control(reg_a, &Control::Status(sm_a), T0 + 4);
            harness.duty(T0 + 4);
            assert_eq!(harness.sender.counters().registrants_joined, 1);
            (reg_b, boot_b, 3u64)
        } else {
            (reg_a, boot_a, 2u64)
        };

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Pending dynamic registrant sends its first SM after close (or open).
        let mut sm = sm_status(target_boot, 0);
        sm.receiver.receiver_id = target_id;
        harness.receive_control(target_addr, &Control::Status(sm), close_at + 5);
        harness.duty(close_at + 5);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();

        if close_guard {
            assert!(
                after_frames.is_empty(),
                "pending dynamic registrant's first SM after close (full={full_case}) must emit no control; got {after_frames:?}"
            );
            assert_eq!(
                after_counters.registrants_joined, quiet_counters.registrants_joined,
                "closed guard must not admit pending registrant (full={full_case})"
            );
            assert_eq!(after_counters.sent, quiet_counters.sent);
            assert!(
                after_counters.registrants_refused > quiet_counters.registrants_refused,
                "closed guard must count refused registrant (full={full_case})"
            );
        } else if full_case {
            assert!(
                after_frames.iter().any(|frame| {
                    frame.destination == target_addr
                        && matches!(
                            frame.control(),
                            Some(Control::Registration(err))
                                if err.stream_id == alias().stream_id
                                    && err.reason == RegistrationReason::DestinationsFull
                        )
                }),
                "open-guard full control must emit ERR REGISTRATION Full; got {after_frames:?}"
            );
            assert_eq!(
                after_counters.registrants_joined,
                quiet_counters.registrants_joined
            );
            assert_eq!(after_counters.sent, quiet_counters.sent + 1);
        } else {
            assert_eq!(
                after_counters.registrants_joined,
                quiet_counters.registrants_joined + 1,
                "open-guard non-full control must admit pending registrant"
            );
            assert_eq!(after_counters.sm_accepted, quiet_counters.sm_accepted + 1);
        }
    };

    run(false, false);
    run(false, true);
    run(true, false);
    run(true, true);
}

/// karyos#1483: a REGISTER sealed in domain 7 reaches
/// `SenderRole::register_sealed`, not `SenderRole::register`, and its
/// `ERR REGISTRATION` leaves bare, past every check keyed by alias. After an
/// effective guard close a full dynamic publication must therefore refuse it
/// silently, before its MAC or the registration table. The open control
/// proves the same envelope elicits `DestinationsFull`.
#[test]
fn a_closed_authenticated_dynamic_guarded_publication_refuses_sealed_register() {
    use crate::wire_auth::{Proof, ProofKind};
    use karyos_protocol::network::RegistrationReason;

    const RECEIVER_ID: u64 = 66;

    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, true);
        let member: SocketAddr = "10.0.0.12:5000".parse().unwrap();
        let registrant: SocketAddr = "10.0.0.13:5000".parse().unwrap();
        let member_boot = [21u64, 22];

        // One registrant takes the only slot, so the next REGISTER is refused.
        let receiver = Receiver {
            receiver_boot_id: member_boot,
            receiver_id: 2,
        };
        let register = Control::Register(RspRegister {
            stream_id: alias().stream_id,
            receiver,
        });
        harness.receive_control(member, &register, T0);
        harness.duty(T0);
        let challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: member_boot,
                nonce: [2, 3],
            },
        });
        harness.receive_control(member, &challenge, T0 + 1);
        harness.duty(T0 + 1);
        let mut status = sm_status(member_boot, 0);
        status.receiver = receiver;
        harness.receive_control(member, &Control::Status(status), T0 + 2);
        harness.duty(T0 + 2);
        assert_eq!(harness.sender.counters().registrants_joined, 1);

        // The publication then takes registrations under its roster key.
        let pair = test_pairwise_key();
        let mut auth = test_publication_auth(alias(), identity());
        auth.enable_registration(&[&[&pair]]).unwrap();
        harness.sender.authenticate_publication(auth);
        harness.receiver.published_auth.push((ENDPOINT, alias()));

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        let proof = Proof::new(
            ProofKind::Register {
                receiver_id: RECEIVER_ID,
            },
            Alias {
                session_id: 0,
                stream_id: alias().stream_id,
            },
            Some(&pair),
            [&pair],
            1,
        )
        .unwrap();
        let mut sealed = [0u8; 256];
        let frames = Control::Register(RspRegister {
            stream_id: alias().stream_id,
            receiver: Receiver {
                receiver_boot_id: [31, 32],
                receiver_id: RECEIVER_ID,
            },
        })
        .encode(&mut sealed)
        .unwrap();
        let length = proof.seal_at(&mut sealed, frames, 0).unwrap();

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();
        let quiet_refused = harness.sender.registrations.counters().refused_full;
        let at = close_at + 5;
        {
            let (events, _keep) = event_ring();
            let mut rx = intake(&mut harness.receiver, &events, at);
            rx.bytes_in(registrant, &sealed[..length]);
        }
        harness.duty(at);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let refused = harness.sender.registrations.counters().refused_full - quiet_refused;
        if close_guard {
            assert!(
                after_frames.is_empty(),
                "closed guard must emit no reply to a sealed REGISTER; got {after_frames:?}"
            );
            assert_eq!(after_counters.sent, quiet_counters.sent);
            assert_eq!(refused, 0);
            assert_eq!(
                after_counters.registers_unknown,
                quiet_counters.registers_unknown + 1,
                "the sealed REGISTER must reach the sender and be refused there"
            );
        } else {
            assert_eq!(after_frames.len(), 1, "got {after_frames:?}");
            assert_eq!(after_frames[0].destination, registrant);
            assert!(matches!(
                after_frames[0].control(),
                Some(Control::Registration(err))
                    if err.stream_id == alias().stream_id
                        && err.reason == RegistrationReason::DestinationsFull
            ));
            assert_eq!(after_counters.sent, quiet_counters.sent + 1);
            assert_eq!(refused, 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): a routed trusted
/// guarded publication whose guard close has taken effect must emit no
/// `PATH_HB` on any idle path. The open-guard positive control proves the
/// same stepped timeline emits `PATH_HB` on both paths when open.
#[test]
fn a_closed_routed_trusted_guarded_publication_emits_no_path_heartbeats() {
    use karyos_sys::log_buffer::AppendOptions;
    use std::num::NonZeroU32;

    let run = |close_guard: bool| {
        let config = AgentConfig::default();
        let interval = config.path_heartbeat_interval;
        let (mut sender, mut receiver) = super::super::roles(&config).unwrap();

        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let cell = Arc::new(AppliedEpoch::new());

        let routes = [
            (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
            (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
        ];
        let (path, mut log) = super::super::super::data::testing::outbound_routed(
            &routes,
            alias(),
            publication(EndpointId(1)).term,
            1,
            false,
        );
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
        let added = sender.command(AgentCommand::<OsSocket>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: publication(EndpointId(1)),
            outbound: path,
            guard: Some(super::super::super::data::GuardSpec {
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
            }),
            roles: None,
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        let published = receiver.command(AgentCommand::<OsSocket>::AddPublishedAlias {
            reply: replies.reserve().unwrap(),
            endpoint: EndpointId(1),
            alias: alias(),
        });
        assert!(matches!(
            published,
            Some((_, AgentEvent::Configured { accepted: true, .. }))
        ));

        let frames = Arc::new(Mutex::new(Vec::<WireFrame>::new()));
        let mut halves = Vec::new();
        for id in 1..=2u32 {
            let ep = EndpointId(id);
            let socket = ScriptedSocket::new();
            let observer = socket.observer();
            let recorded = Arc::clone(&frames);
            observer.set_send_hook(Box::new(move |route, datagrams| {
                let mut log = recorded.lock().unwrap();
                for datagram in datagrams {
                    log.push(WireFrame {
                        endpoint: ep,
                        destination: route.address(),
                        bytes: datagram.to_vec(),
                    });
                }
            }));
            for _ in 0..128 {
                observer.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
            let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
            let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
            let (tx, _rx) = endpoint.split().unwrap();
            halves.push((ep, Half::Tx(Box::new(tx))));
        }

        // Establish on EndpointId(1) via CHALLENGE + SM.
        let peer = destination();
        let _ = sender.duty(&mut halves, T0).unwrap();
        let challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: RECEIVER_BOOT,
                nonce: [91, 92],
            },
        });
        {
            let (events, _keep) = event_ring();
            let mut rx = intake(&mut receiver, &events, T0 + 1);
            rx.bytes_in(peer, &encoded(&challenge));
        }
        let _ = sender.duty(&mut halves, T0 + 1).unwrap();
        let status = Control::Status(sm_status(RECEIVER_BOOT, 0));
        {
            let (events, _keep) = event_ring();
            let mut rx = intake(&mut receiver, &events, T0 + 2);
            rx.bytes_in(peer, &encoded(&status));
        }
        let _ = sender.duty(&mut halves, T0 + 2).unwrap();
        assert_eq!(sender.bound_receivers(alias()), vec![Some(1)]);

        // Append one datagram and serve so both paths send DATA and arm
        // their idle timers.
        let _ = log.publications[0]
            .append(&[7u8; 1000], AppendOptions::default())
            .unwrap();
        for step in 3..6u64 {
            let _ = sender.duty(&mut halves, T0 + step).unwrap();
        }

        let close_at = T0 + 10;
        if close_guard {
            let closed = karyos_sys::guard::close(&word.words()[0]).unwrap();
            assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
            let _ = sender.duty(&mut halves, close_at).unwrap();
            let applied = cell.try_read().unwrap();
            assert_eq!(applied.epoch, 3);
            assert_eq!(applied.in_flight, 0);
        } else {
            let _ = sender.duty(&mut halves, close_at).unwrap();
        }

        let quiet_frames = frames.lock().unwrap().len();
        let quiet_counters = sender.counters();

        // Advance past path_heartbeat_interval with no new DATA across two
        // cycles.
        let due_at = close_at + interval + 1;
        let _ = sender.duty(&mut halves, due_at).unwrap();
        let _ = sender.duty(&mut halves, due_at + 1).unwrap();

        let after_frames = frames.lock().unwrap()[quiet_frames..].to_vec();
        let after_counters = sender.counters();
        let hbs_ep1 = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == EndpointId(1)
                    && matches!(
                        frame.control(),
                        Some(Control::PathHeartbeat(hb)) if hb.alias == alias()
                    )
            })
            .count();
        let hbs_ep2 = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == EndpointId(2)
                    && matches!(
                        frame.control(),
                        Some(Control::PathHeartbeat(hb)) if hb.alias == alias()
                    )
            })
            .count();

        if close_guard {
            assert!(
                after_frames.is_empty(),
                "closed routed guarded publication must emit no PATH_HB or control; got {after_frames:?}"
            );
            assert_eq!(
                after_counters.path_heartbeats_sent,
                quiet_counters.path_heartbeats_sent
            );
            assert_eq!(after_counters.sent, quiet_counters.sent);
        } else {
            assert_eq!(hbs_ep1, 1, "open-guard control must emit PATH_HB on path 1");
            assert_eq!(hbs_ep2, 1, "open-guard control must emit PATH_HB on path 2");
            assert_eq!(
                after_counters.path_heartbeats_sent,
                quiet_counters.path_heartbeats_sent + 2
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): when a guard close
/// becomes effective directly while `SETUP ANNOUNCE`s are still pending in
/// `ControlRoutes::waiting` (without an intervening `SenderRole::duty` purge),
/// draining through `send_with`, `send_raw`, or `close_lingering` must purge
/// the closed publication's queued `SETUP ANNOUNCE` while still draining an
/// open sibling alias on the same endpoint and route. Open-guard positive
/// controls prove each path drains both queued announces when open.
#[test]
fn an_intervening_guard_close_purges_waiting_announces_on_send_with_send_raw_and_close_lingering() {
    #[derive(Clone, Copy, Debug)]
    enum DrainPath {
        SendWith,
        SendRaw,
        CloseLingering,
    }

    let run = |path: DrainPath, close_guard: bool| {
        let config = AgentConfig {
            control_routes: 1,
            ..AgentConfig::default()
        };
        let mut harness = GuardedHarness::new(config, true, false);
        let peer = destination();

        // Add an open sibling guarded publication on the same endpoint and
        // destination route to verify static alias isolation in `waiting`.
        let sibling_alias = Alias {
            session_id: alias().session_id,
            stream_id: alias().stream_id + 1,
        };
        let sibling_identity = karyos_protocol::network::Identity {
            driver_id: identity().driver_id,
            registration_id: identity().registration_id + 1,
            incarnation: 1,
        };
        let mut sibling_pub = publication(ENDPOINT);
        sibling_pub.alias = sibling_alias;
        sibling_pub.identity = sibling_identity;
        let sibling_word = Arc::new(karyos_client::HeapWords::zeroed(1));
        sibling_word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(
            karyos_sys::guard::reopen(&sibling_word.words()[0], 1),
            Ok(2)
        );
        let sibling_cell = Arc::new(AppliedEpoch::new());
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
        let (sibling_outbound, _sibling_log) = super::super::super::data::testing::outbound(
            ENDPOINT,
            sibling_alias,
            peer,
            sibling_pub.term,
            1,
            true,
        );
        let added = harness
            .sender
            .command(AgentCommand::<OsSocket>::AddPublication {
                reply: replies.reserve().unwrap(),
                publication: sibling_pub,
                outbound: sibling_outbound,
                guard: Some(super::super::super::data::GuardSpec {
                    lease: None,
                    handoff_bound: 0,
                    word: Arc::clone(&sibling_word) as Arc<dyn karyos_client::SharedWords>,
                    cell: Arc::clone(&sibling_cell),
                    epoch: 2,
                    empty_since: None,
                    rate: None,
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

        // Fill the cached control route table with closing entries so both
        // publications' initial ANNOUNCEs enter `ControlRoutes::waiting`.
        let unrelated_alias = Alias {
            session_id: 99,
            stream_id: 100,
        };
        let unrelated_dest = |port: u16| SocketAddr::from(([10, 0, 0, 50], port));
        let unrelated_control = Control::Challenge(RspChallenge {
            alias: unrelated_alias,
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [31, 32],
            },
        });
        let _ = harness.sender.send(
            &mut harness.halves,
            ENDPOINT,
            unrelated_dest(5000),
            &unrelated_control,
        );
        let slot = harness
            .sender
            .routes
            .iter()
            .position(|slot| slot.endpoint == Some(ENDPOINT))
            .unwrap();
        harness.sender.routes[slot].routes.hold_closes = true;
        for port in 5001..5006 {
            let _ = harness.sender.send(
                &mut harness.halves,
                ENDPOINT,
                unrelated_dest(port),
                &unrelated_control,
            );
        }
        assert!(
            harness.sender.counters().blocked_other >= 1,
            "route cache must be full of closing entries ({path:?})"
        );
        assert_eq!(harness.sender.routes[slot].routes.waiting(), 0);

        // Queue both publications' SETUP ANNOUNCEs in `waiting`.
        harness.duty(T0);
        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            2,
            "primary and sibling ANNOUNCEs must be queued before close ({path:?})"
        );

        // Apply the guard close directly WITHOUT running `duty`, so `waiting`
        // still holds both queued ANNOUNCEs when the drain path runs.
        if close_guard {
            harness.close_guard_directly();
            assert_eq!(
                harness.sender.routes[slot].routes.waiting(),
                2,
                "direct effective close must leave waiting queue unpurged until drain ({path:?})"
            );
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();
        harness.sender.routes[slot].routes.hold_closes = false;

        match path {
            DrainPath::SendWith => {
                let sent = harness.sender.send(
                    &mut harness.halves,
                    ENDPOINT,
                    unrelated_dest(5000),
                    &unrelated_control,
                );
                assert!(sent.submitted(), "send_with trigger must transmit");
            }
            DrainPath::SendRaw => {
                let raw = encoded(&unrelated_control);
                let sent = harness.sender.send_raw(
                    &mut harness.halves,
                    ENDPOINT,
                    unrelated_dest(5000),
                    &raw,
                );
                assert!(sent.submitted(), "send_raw trigger must transmit");
                assert_eq!(
                    harness.sender.counters().raw_sent,
                    quiet_counters.raw_sent + 1
                );
            }
            DrainPath::CloseLingering => {
                harness.sender.close_removed(&mut harness.halves, T0 + 10);
            }
        }

        let after_frames = harness.frames_since(quiet_frames);
        let primary_announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && frame.control_alias() == Some(alias())
            })
            .collect();
        let sibling_announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && frame.control_alias() == Some(sibling_alias)
            })
            .collect();

        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            0,
            "waiting queue must be empty after drain ({path:?}, close_guard={close_guard})"
        );
        assert_eq!(
            sibling_announces.len(),
            1,
            "open sibling ANNOUNCE must still drain ({path:?}, close_guard={close_guard})"
        );

        if close_guard {
            assert!(
                primary_announces.is_empty(),
                "closed primary ANNOUNCE must be purged before drain ({path:?}): {primary_announces:?}"
            );
        } else {
            assert_eq!(
                primary_announces.len(),
                1,
                "open-guard control must drain primary ANNOUNCE ({path:?})"
            );
        }
    };

    for path in [
        DrainPath::SendWith,
        DrainPath::SendRaw,
        DrainPath::CloseLingering,
    ] {
        run(path, false);
        run(path, true);
    }
}

/// karyos#1483 (guards-and-abort.md, Session abort): when a corrupt guard word
/// closes an authenticated guarded publication with `applied_epoch == 0`,
/// `abort_closed_guards` must mark the incarnation terminal and retire it as
/// interrupted without signing or sending a `SESSION_ABORT` using an invented
/// epoch. The real-close positive control proves the same authenticated
/// publication signs and transmits a `SESSION_ABORT` when a valid closed epoch
/// is applied.
#[test]
fn an_authenticated_corrupt_guard_retires_interrupted_without_invented_epoch_abort() {
    use super::super::publish_auth::{AbortAuthority, PublicationAuth};
    use crate::authority::Ed25519Signer;

    let run = |corrupt: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        harness.establish(T0);

        let channel = crate::wire_keys::parse(
            "3-1.key",
            b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n",
        )
        .unwrap();
        let pair = test_pairwise_key();
        let auth =
            PublicationAuth::new(ENDPOINT, alias(), identity(), 1, &channel, &[&[&pair]]).unwrap();
        harness.sender.authenticate_publication(auth);
        harness.sender.set_abort_authority(
            ENDPOINT,
            alias(),
            AbortAuthority::new(Ed25519Signer::from_seed(&[9; 32]), 10, 10),
        );
        harness.sender.set_abort_guard(ENDPOINT, alias(), 11);

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        if corrupt {
            harness.word.words()[0].store(0, Ordering::Release);
        } else {
            let closed = karyos_sys::guard::close(&harness.word.words()[0]).unwrap();
            assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
        }

        // First duty applies the guard close in between_gates; second duty
        // runs abort_closed_guards and send_aborts.
        harness.duty(T0 + 10);
        harness.duty(T0 + 11);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        assert!(harness.sender.incarnation_aborting(ENDPOINT, alias()));
        assert!(harness.sender.establishment_blocked(ENDPOINT, alias()));

        if corrupt {
            assert!(
                after_frames.is_empty(),
                "corrupt guard must not transmit a signed SESSION_ABORT with an invented epoch; got {after_frames:?}"
            );
            assert_eq!(after_counters.aborts_sent, quiet_counters.aborts_sent);
            assert_eq!(
                after_counters.aborts_unrequested,
                quiet_counters.aborts_unrequested + 1
            );
            assert_eq!(
                after_counters.aborts_interrupted,
                quiet_counters.aborts_interrupted + 1
            );
            assert_eq!(harness.sender.pending_aborts(), 0);
        } else {
            assert!(
                !after_frames.is_empty(),
                "real guard close positive control must transmit signed SESSION_ABORT"
            );
            assert_eq!(after_counters.aborts_sent, quiet_counters.aborts_sent + 1);
            assert_eq!(
                after_counters.aborts_unrequested,
                quiet_counters.aborts_unrequested
            );
            assert_eq!(
                after_counters.aborts_interrupted,
                quiet_counters.aborts_interrupted
            );
            assert_eq!(harness.sender.pending_aborts(), 1);
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): when a receiver on the
/// same endpoint originates a `ControlItem::Outgoing` (a `CHALLENGE` for a
/// subscribed remote stream) after a guarded publication's guard close took
/// effect directly while its `SETUP ANNOUNCE` is still queued in
/// `ControlRoutes::waiting`, the receiver's outgoing control must still
/// transmit while the closed publication's queued `SETUP ANNOUNCE` is purged.
/// The open-guard positive control verifies both controls transmit when open.
#[test]
fn a_receiver_originated_outgoing_control_sends_while_purging_a_closed_publications_waiting_announce()
 {
    use karyos_protocol::network::{Identity, SetupAnnounce, TermParams};

    let run = |close_guard: bool| {
        let config = AgentConfig {
            control_routes: 1,
            ..AgentConfig::default()
        };
        let mut harness = GuardedHarness::new(config, true, false);
        let peer = destination();

        // Subscribe on ENDPOINT to a distinct remote stream so ReceiverRole
        // originates a real `ControlItem::Outgoing` (`Control::Challenge`) on
        // ENDPOINT when a remote SETUP ANNOUNCE arrives.
        let remote_alias = Alias {
            session_id: alias().session_id + 10,
            stream_id: alias().stream_id + 10,
        };
        let remote_identity = Identity {
            driver_id: [identity().driver_id[0] + 10, identity().driver_id[1]],
            registration_id: identity().registration_id + 10,
            incarnation: 1,
        };
        let remote_sender: SocketAddr = "10.0.0.55:5000".parse().unwrap();
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
        let subscribed = harness
            .receiver
            .command(AgentCommand::<OsSocket>::AddSubscription {
                reply: replies.reserve().unwrap(),
                endpoint: ENDPOINT,
                stream_id: remote_alias.stream_id,
                max_term_length: super::super::super::images::DEFAULT_MAX_IMAGE_TERM_LENGTH,
                reliable: true,
                multicast: false,
                control_group: None,
                identity: None,
                conflated: None,
                solicit_from: None,
                register_at: None,
                path_skew: None,
            });
        assert!(matches!(
            subscribed,
            Some((_, AgentEvent::Configured { accepted: true, .. }))
        ));

        // Fill the cached control route table on ENDPOINT with closing entries
        // so the guarded publication's initial ANNOUNCE enters `waiting`.
        let filler_alias = Alias {
            session_id: 99,
            stream_id: 100,
        };
        let filler_dest = |port: u16| SocketAddr::from(([10, 0, 0, 50], port));
        let filler_control = Control::Challenge(RspChallenge {
            alias: filler_alias,
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [31, 32],
            },
        });
        let _ = harness.sender.send(
            &mut harness.halves,
            ENDPOINT,
            filler_dest(5000),
            &filler_control,
        );
        let slot = harness
            .sender
            .routes
            .iter()
            .position(|slot| slot.endpoint == Some(ENDPOINT))
            .unwrap();
        harness.sender.routes[slot].routes.hold_closes = true;
        for port in 5001..5006 {
            let _ = harness.sender.send(
                &mut harness.halves,
                ENDPOINT,
                filler_dest(port),
                &filler_control,
            );
        }
        assert!(
            harness.sender.counters().blocked_other >= 1,
            "route cache must be full of closing entries"
        );
        assert_eq!(harness.sender.routes[slot].routes.waiting(), 0);

        // Queue the guarded publication's SETUP ANNOUNCE in `waiting`.
        harness.duty(T0);
        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            1,
            "guarded publication ANNOUNCE must be queued in waiting"
        );

        // Close the guard directly without running duty so `waiting` still
        // holds the queued ANNOUNCE when `drain_controls` processes the
        // receiver-originated `ControlItem::Outgoing`.
        if close_guard {
            harness.close_guard_directly();
            assert_eq!(
                harness.sender.routes[slot].routes.waiting(),
                1,
                "direct close must leave queued ANNOUNCE in waiting until drain"
            );
        }

        // Release held closes, then deliver a remote SETUP ANNOUNCE to
        // ReceiverRole so it posts `ControlItem::Outgoing(Challenge)` to
        // SenderRole on the same endpoint.
        harness.sender.routes[slot].routes.hold_closes = false;
        let quiet_frames = harness.frame_count();
        let remote_announce = Control::SetupAnnounce(SetupAnnounce {
            alias: remote_alias,
            identity: remote_identity,
            term: TermParams {
                term_length: 65_536,
                initial_term_id: 9,
                mtu: 1408,
            },
            lane_count: 1,
        });
        harness.receive_control(remote_sender, &remote_announce, T0 + 10);
        harness.duty(T0 + 10);

        let after_frames = harness.frames_since(quiet_frames);
        let receiver_challenges: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == remote_sender
                    && matches!(
                        frame.control(),
                        Some(Control::Challenge(challenge)) if challenge.alias == remote_alias
                    )
            })
            .collect();
        let guarded_announces: Vec<_> = after_frames
            .iter()
            .filter(|frame| {
                frame.endpoint == ENDPOINT
                    && frame.destination == peer
                    && frame.control_alias() == Some(alias())
            })
            .collect();

        assert_eq!(
            receiver_challenges.len(),
            1,
            "receiver-originated ControlItem::Outgoing must still transmit (close_guard={close_guard})"
        );
        assert_eq!(
            harness.sender.routes[slot].routes.waiting(),
            0,
            "waiting queue must be empty after drain (close_guard={close_guard})"
        );

        if close_guard {
            assert!(
                guarded_announces.is_empty(),
                "closed guarded publication's queued ANNOUNCE must be purged: {guarded_announces:?}"
            );
        } else {
            assert_eq!(
                guarded_announces.len(),
                1,
                "open-guard control must drain its queued ANNOUNCE alongside receiver outgoing control"
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): an endpoint reset with
/// `BackendEpoch` advance while a trusted guarded publication is closed must
/// preserve terminal silence on the reopened epoch: no DATA, no SETUP ANSWER,
/// no RTTM REPLY, no NAK REPLY, and no re-announce after binding expiry. The
/// open-guard positive control proves the same reset and epoch advance
/// resumes DATA and control emission on the new epoch.
#[test]
fn a_closed_trusted_guarded_publication_stays_silent_across_an_endpoint_reset_and_epoch_advance() {
    use karyos_sys::log_buffer::AppendOptions;

    let run = |close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        let peer = destination();
        harness.establish(T0);

        // Send an initial DATA frame so the publication opens its route and
        // TX queue on the initial BackendEpoch.
        let _ = harness.log.publications[0]
            .append(&[1u8; 1000], AppendOptions::default())
            .unwrap();
        let before_first = harness.frame_count();
        harness.duty(T0 + 5);
        assert!(
            harness
                .frames_since(before_first)
                .iter()
                .any(|frame| matches!(classify(&frame.bytes), Ok(Datagram::DataBatch(_)))),
            "initial DATA must transmit before reset"
        );

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        // Reset and reopen ENDPOINT, advancing BackendEpoch.
        let (old_epoch, new_epoch) = harness.reset_endpoint(close_at + 2);
        assert!(new_epoch > old_epoch);

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Append fresh DATA and inject late CHALLENGE, RTTM REQUEST, and
        // out-of-range NAK on the reopened epoch.
        let _ = harness.log.publications[0]
            .append(&[2u8; 1000], AppendOptions::default())
            .unwrap();
        let after_reset = close_at + 10;
        let late_challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [41, 42],
            },
        });
        let rttm = Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            probe_id: 201,
            kind: RttmKind::Request,
        });
        let nak = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start: 8192,
                length: 1056,
            },
        });
        for control in [&late_challenge, &rttm, &nak] {
            harness.receive_control(peer, control, after_reset);
        }
        harness.duty(after_reset);

        // Step past liveness timeout and several setup intervals so any
        // binding expiry re-announce would trigger.
        let expired_at = after_reset + harness.config.image_liveness_timeout + 1;
        let setup_interval = harness.config.setup_interval;
        for step in 0..3u64 {
            harness.duty(expired_at + step * setup_interval);
        }

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();

        if close_guard {
            assert!(
                after_frames.is_empty(),
                "terminal silence must survive endpoint reset and BackendEpoch advance; got {after_frames:?}"
            );
            assert_eq!(after_counters.sent, quiet_counters.sent);
            assert_eq!(after_counters.rttm_replied, quiet_counters.rttm_replied);
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies);
            assert_eq!(
                after_counters.heartbeats_sent,
                quiet_counters.heartbeats_sent
            );
            let outbound = harness
                .sender
                .publications
                .iter()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate().unwrap();
            assert!(gate.guard_closed());
            assert_eq!(gate.applied_epoch(), 3);
        } else {
            assert!(
                after_frames
                    .iter()
                    .any(|frame| matches!(classify(&frame.bytes), Ok(Datagram::DataBatch(_)))),
                "open-guard control must resume DATA on the new BackendEpoch"
            );
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::SetupAnswer(answer)) if answer.alias == alias()
                )),
                "open-guard control must emit SETUP ANSWER on the new BackendEpoch"
            );
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::Rttm(r))
                        if r.alias == alias() && matches!(r.kind, RttmKind::Reply { .. })
                )),
                "open-guard control must emit RTTM REPLY on the new BackendEpoch"
            );
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::NakReply(reply))
                        if reply.alias == alias() && reply.reason == NakReplyReason::RangeInvalid
                )),
                "open-guard control must emit NAK REPLY on the new BackendEpoch"
            );
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::SetupAnnounce(announce)) if announce.alias == alias()
                )),
                "open-guard control must re-announce after binding expiry on the new BackendEpoch"
            );
        }
    };

    run(false);
    run(true);
}

/// karyos#1483 (guards-and-abort.md, Trusted sockets): `RemovePublication`
/// linger after an effective guard close on a trusted publication must emit
/// zero EOS frames and zero control frames, both when the lane drained to its
/// seal before close and when an unsent tail was stopped by the guard close,
/// while still completing the linger and reporting `SenderSessionDrained`.
/// Open-guard positive controls verify the same linger emits repeated EOS
/// frames and control replies when the guard stays open.
#[test]
fn a_closed_trusted_guarded_publication_emits_no_eos_or_controls_during_remove_publication_linger()
{
    use karyos_sys::log_buffer::AppendOptions;

    let run = |drained_before_close: bool, close_guard: bool| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        let peer = destination();
        harness.establish(T0);

        // Append a frame; either send it before close (already drained to the
        // seal) or leave it unsent when the guard closes (abandoned at bound).
        let _ = harness.log.publications[0]
            .append(&[5u8; 1000], AppendOptions::default())
            .unwrap();
        if drained_before_close {
            let before_first = harness.frame_count();
            harness.duty(T0 + 5);
            assert!(
                harness
                    .frames_since(before_first)
                    .iter()
                    .any(|frame| matches!(classify(&frame.bytes), Ok(Datagram::DataBatch(_)))),
                "first send must drain before close"
            );
        }

        let close_at = T0 + 10;
        if close_guard {
            harness.close_guard_effectively(close_at);
        } else {
            harness.duty(close_at);
        }

        // Publisher releases and conductor seals the lane, then the conductor
        // requests RemovePublication with a multi-interval linger.
        harness.log.publications.clear();
        harness.log.conductors[0].seal().unwrap();
        let _ = harness.log.conductors[0].duty_cycle().unwrap();

        let interval = harness.config.path_heartbeat_interval;
        let linger = interval * 3;
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(8).unwrap());
        let removing = harness
            .sender
            .command(AgentCommand::<OsSocket>::RemovePublication {
                reply: replies.reserve().unwrap(),
                endpoint: ENDPOINT,
                alias: alias(),
                registration: identity().registration_id,
                linger,
            });
        assert!(matches!(
            removing,
            Some((
                _,
                AgentEvent::PublicationDraining {
                    endpoint: ENDPOINT,
                    found: true,
                    ..
                }
            ))
        ));

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        // Step through the linger, injecting late CHALLENGE, RTTM REQUEST,
        // and out-of-range NAK during the linger window.
        let remove_at = close_at + 10;
        harness.duty(remove_at);

        let mid_linger = remove_at + interval;
        let late_challenge = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: LATE_BOOT,
                nonce: [61, 62],
            },
        });
        let rttm = Control::Rttm(Rttm {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            probe_id: 301,
            kind: RttmKind::Request,
        });
        let nak = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start: 8192,
                length: 1056,
            },
        });
        for control in [&late_challenge, &rttm, &nak] {
            harness.receive_control(peer, control, mid_linger);
        }
        harness.duty(mid_linger);

        for step in 2..=4u64 {
            harness.duty(remove_at + step * interval);
        }

        let mut drained_events = Vec::new();
        harness.sender.report_drained::<OsSocket>(|event| {
            drained_events.push(event);
            true
        });
        assert!(
            matches!(
                drained_events.as_slice(),
                [AgentEvent::SenderSessionDrained {
                    endpoint: ENDPOINT,
                    alias: drained_alias,
                    registration,
                }] if *drained_alias == alias() && *registration == identity().registration_id
            ),
            "linger must complete and report SenderSessionDrained (drained_before_close={drained_before_close}, close_guard={close_guard}); got {drained_events:?}"
        );

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();
        let eos_frames: Vec<_> = after_frames
            .iter()
            .filter(|frame| frame.has_eos())
            .collect();

        if close_guard {
            assert!(
                after_frames.is_empty(),
                "closed guard must emit zero EOS or control frames during RemovePublication linger (drained_before_close={drained_before_close}); got {after_frames:?}"
            );
            assert_eq!(after_counters.eos_sent, 0);
            assert_eq!(after_counters.sent, quiet_counters.sent);
            assert_eq!(after_counters.rttm_replied, quiet_counters.rttm_replied);
            assert_eq!(after_counters.nak_replies, quiet_counters.nak_replies);
            assert_eq!(
                after_counters.removals_guard_closed,
                quiet_counters.removals_guard_closed + 1
            );
            assert_eq!(
                after_counters.removals_undrained,
                quiet_counters.removals_undrained
            );
        } else {
            assert!(
                eos_frames.len() >= 2,
                "open-guard control must emit repeated EOS frames during linger (drained_before_close={drained_before_close}); got {} (eos_sent={}, undrained={}, guard_closed={}, unestablished={}, after_frames={})",
                eos_frames.len(),
                after_counters.eos_sent,
                after_counters.removals_undrained,
                after_counters.removals_guard_closed,
                after_counters.removals_unestablished,
                after_frames.len(),
            );
            assert!(after_counters.eos_sent >= 2);
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::Rttm(r))
                        if r.alias == alias() && matches!(r.kind, RttmKind::Reply { .. })
                )),
                "open-guard control must still emit RTTM REPLY during linger"
            );
            assert!(
                after_frames.iter().any(|frame| matches!(
                    frame.control(),
                    Some(Control::NakReply(reply))
                        if reply.alias == alias() && reply.reason == NakReplyReason::RangeInvalid
                )),
                "open-guard control must still emit NAK REPLY during linger"
            );
            assert_eq!(
                after_counters.removals_guard_closed,
                quiet_counters.removals_guard_closed
            );
            assert_eq!(
                after_counters.removals_undrained,
                quiet_counters.removals_undrained
            );
        }
    };

    run(true, false);
    run(true, true);
    run(false, false);
    run(false, true);
}

/// Decoded DATA record extracted from a transmitted `DataBatch` datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedDataFrame {
    endpoint: EndpointId,
    destination: SocketAddr,
    alias: Alias,
    lane: Lane,
    term_id: karyos_sys::term::TermId,
    term_offset: u32,
    extent: u32,
    payload: Vec<u8>,
}

/// Decodes every `Data` record from every `DataBatch` datagram in `frames`,
/// validating each datagram against the publication term parameters and the
/// batch's `(session_id, stream_id)` alias.
fn decode_data_frames(frames: &[WireFrame]) -> Vec<DecodedDataFrame> {
    use karyos_sys::receive::{FrameKind, ImageParams, Item, ValidatedDatagram};

    let mut out = Vec::new();
    for frame in frames {
        let Ok(Datagram::DataBatch(batch)) = classify(&frame.bytes) else {
            continue;
        };
        let term = publication(frame.endpoint).term;
        let term_length = karyos_sys::sizing::TermLength::try_new(term.term_length).unwrap();
        let params = ImageParams::new(
            batch.alias().session_id,
            batch.alias().stream_id,
            1,
            term_length,
            term.mtu,
        )
        .unwrap();
        let validated = ValidatedDatagram::parse(batch.bytes(), &params).unwrap();
        for item in validated.items() {
            let Item::Frame(data) = item else {
                panic!("unexpected heartbeat item inside DataBatch: {item:?}");
            };
            assert_eq!(data.kind(), FrameKind::Data);
            assert_eq!(data.lane(), batch.lane());
            let header_len = usize::try_from(data.image_word0().flags().header_length()).unwrap();
            let payload = data.body()[header_len - 8..].to_vec();
            out.push(DecodedDataFrame {
                endpoint: frame.endpoint,
                destination: frame.destination,
                alias: batch.alias(),
                lane: data.lane(),
                term_id: data.term_id(),
                term_offset: data.term_offset(),
                extent: data.extent(),
                payload,
            });
        }
    }
    out
}

/// Returns the alias carried by a trusted `WireFrame` (DATA, Heartbeat, or
/// Control), if any.
fn trusted_frame_alias(frame: &WireFrame) -> Option<Alias> {
    match classify(&frame.bytes) {
        Ok(Datagram::DataBatch(batch) | Datagram::Heartbeat(batch)) => Some(batch.alias()),
        Ok(Datagram::Control(_)) => frame.control_alias(),
        Ok(_) | Err(_) => None,
    }
}

/// Builds a `DecodedDataFrame` for a single 1000-byte payload frame on lane 0
/// of the default test publication term.
fn expected_data_frame(alias: Alias, term_offset: u32, payload: &[u8]) -> DecodedDataFrame {
    let term = publication(ENDPOINT).term;
    DecodedDataFrame {
        endpoint: ENDPOINT,
        destination: destination(),
        alias,
        lane: Lane::ZERO,
        term_id: karyos_sys::term::TermId::new(u32::try_from(term.initial_term_id).unwrap()),
        term_offset,
        extent: 1056,
        payload: payload.to_vec(),
    }
}

/// The pairwise key of receiver 66, the one entry of the test roster.
fn test_pairwise_key() -> crate::wire_keys::KeyFile {
    crate::wire_keys::parse(
            "9-1.key",
            b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
        )
        .unwrap()
}

/// Builds a test `PublicationAuth` for `(ENDPOINT, alias, identity)` using
/// static channel and pairwise test keys.
fn test_publication_auth(
    alias: Alias,
    identity: karyos_protocol::network::Identity,
) -> super::super::publish_auth::PublicationAuth {
    let channel = crate::wire_keys::parse(
        "3-1.key",
        b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n",
    )
    .unwrap();
    let pair = crate::wire_keys::parse(
        "9-1.key",
        b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
    .unwrap();
    super::super::publish_auth::PublicationAuth::new(
        ENDPOINT,
        alias,
        identity,
        1,
        &channel,
        &[&[&pair]],
    )
    .unwrap()
}

/// Verifies a signed `SESSION_ABORT` datagram against `verifier` and checks
/// every decoded field of `SessionAbort`.
fn assert_signed_abort(
    frame: &WireFrame,
    key_id: u32,
    verifier: &crate::authority::Ed25519Verifier,
    expected: karyos_protocol::network::authenticated::SessionAbort,
) {
    use karyos_protocol::network::authenticated::AuthControl;
    use karyos_protocol::protection::signed::{SignedBinding, SignedDomain, open_signed};

    assert_eq!(frame.endpoint, ENDPOINT);
    assert_eq!(frame.destination, destination());
    let binding = SignedBinding {
        domain: SignedDomain::SessionAbort,
        party_epoch: 0,
        session_id: expected.alias.session_id,
        stream_id: expected.alias.stream_id,
        key_id,
    };
    let opened = open_signed(&frame.bytes, &binding, verifier).unwrap();
    let body = &frame.bytes[opened.start..opened.start + opened.body];
    let decoded = AuthControl::decode(body).unwrap();
    let AuthControl::Abort(abort) = decoded else {
        panic!("expected AuthControl::Abort, got {decoded:?}");
    };
    assert_eq!(abort, expected);
}

/// Multi-publication test harness with `count` guarded publications on
/// distinct aliases and identities sharing one `SenderRole` and
/// `ScriptedSocket`.
struct MultiPubHarness {
    sender: super::super::SenderRole,
    receiver: super::super::ReceiverRole,
    halves: Halves,
    frames: Arc<Mutex<Vec<WireFrame>>>,
    aliases: Vec<Alias>,
    identities: Vec<karyos_protocol::network::Identity>,
    words: Vec<Arc<karyos_client::HeapWords>>,
    cells: Vec<Arc<AppliedEpoch>>,
    logs: Vec<super::super::super::data::testing::TestLog>,
}

impl MultiPubHarness {
    fn new(pub_count: usize) -> Self {
        let config = AgentConfig::default();
        let (mut sender, mut receiver) = super::super::roles(&config).unwrap();
        let peer = destination();
        let ring_cap = pub_count.saturating_mul(2).max(16).next_power_of_two();
        let (replies, _keep) =
            super::super::ring::ring::<AgentEvent<OsSocket>>(NonZeroUsize::new(ring_cap).unwrap());

        let mut aliases = Vec::with_capacity(pub_count);
        let mut identities = Vec::with_capacity(pub_count);
        let mut words = Vec::with_capacity(pub_count);
        let mut cells = Vec::with_capacity(pub_count);
        let mut logs = Vec::with_capacity(pub_count);

        for i in 0..pub_count {
            let pub_alias = Alias {
                session_id: alias().session_id,
                stream_id: alias().stream_id + i32::try_from(i).unwrap(),
            };
            let pub_identity = karyos_protocol::network::Identity {
                driver_id: identity().driver_id,
                registration_id: identity().registration_id + u64::try_from(i).unwrap(),
                incarnation: 1,
            };
            let mut pub_spec = publication(ENDPOINT);
            pub_spec.alias = pub_alias;
            pub_spec.identity = pub_identity;

            let word = Arc::new(karyos_client::HeapWords::zeroed(1));
            word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
            assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
            let cell = Arc::new(AppliedEpoch::new());

            let (path, log) = super::super::super::data::testing::outbound(
                ENDPOINT,
                pub_alias,
                peer,
                pub_spec.term,
                1,
                true,
            );
            let added = sender.command(AgentCommand::<OsSocket>::AddPublication {
                reply: replies.reserve().unwrap(),
                publication: pub_spec,
                outbound: path,
                guard: Some(super::super::super::data::GuardSpec {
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
                }),
                roles: None,
            });
            assert!(matches!(
                added,
                Some((_, AgentEvent::PublicationAdded { .. }))
            ));
            let published = receiver.command(AgentCommand::<OsSocket>::AddPublishedAlias {
                reply: replies.reserve().unwrap(),
                endpoint: ENDPOINT,
                alias: pub_alias,
            });
            assert!(matches!(
                published,
                Some((_, AgentEvent::Configured { accepted: true, .. }))
            ));

            aliases.push(pub_alias);
            identities.push(pub_identity);
            words.push(word);
            cells.push(cell);
            logs.push(log);
        }

        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let frames = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&frames);
        observer.set_send_hook(Box::new(move |route, datagrams| {
            let mut log = recorded.lock().unwrap();
            for datagram in datagrams {
                log.push(WireFrame {
                    endpoint: ENDPOINT,
                    destination: route.address(),
                    bytes: datagram.to_vec(),
                });
            }
        }));
        for _ in 0..4096 {
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let instance = InstanceId::new(std::num::NonZeroU32::new(1).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        let halves: Halves = vec![(ENDPOINT, Half::Tx(Box::new(tx)))];

        Self {
            sender,
            receiver,
            halves,
            frames,
            aliases,
            identities,
            words,
            cells,
            logs,
        }
    }

    fn receive_control(&mut self, control: &Control, now: u64) {
        let (events, _keep) = event_ring();
        let mut rx = intake(&mut self.receiver, &events, now);
        rx.bytes_in(destination(), &encoded(control));
    }

    fn duty(&mut self, now: u64) -> u32 {
        self.sender.duty(&mut self.halves, now).unwrap()
    }

    fn frame_count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    fn frames_since(&self, start: usize) -> Vec<WireFrame> {
        self.frames.lock().unwrap()[start..].to_vec()
    }

    /// Establishes all publications on distinct aliases, spacing challenges
    /// under the default 20/s answer rate, and returns the timestamp after
    /// the last establishment step.
    fn establish_all(&mut self, start_ns: u64) -> u64 {
        let _ = self.duty(start_ns);
        let spacing_ns = 60_000_000u64;
        for i in 0..self.aliases.len() {
            let t = start_ns + (u64::try_from(i).unwrap() + 1) * spacing_ns;
            let challenge = Control::Challenge(RspChallenge {
                alias: self.aliases[i],
                identity: self.identities[i],
                challenge: ChallengeBlock {
                    receiver_boot_id: RECEIVER_BOOT,
                    nonce: [100 + u64::try_from(i).unwrap(), 200],
                },
            });
            self.receive_control(&challenge, t);
            let _ = self.duty(t);

            let mut status = sm_status(RECEIVER_BOOT, 0);
            status.alias = self.aliases[i];
            status.identity = self.identities[i];
            self.receive_control(&Control::Status(status), t + 1);
            let _ = self.duty(t + 1);
            assert_eq!(self.sender.bound_receivers(self.aliases[i]), vec![Some(1)]);
        }
        start_ns + (u64::try_from(self.aliases.len()).unwrap() + 1) * spacing_ns
    }

    fn nak(&mut self, pub_index: usize, start: u64, length: u32, now: u64) {
        let control = Control::Nak(Nak {
            alias: self.aliases[pub_index],
            identity: self.identities[pub_index],
            receiver: Receiver {
                receiver_boot_id: RECEIVER_BOOT,
                receiver_id: 1,
            },
            range: karyos_protocol::network::NakRange {
                lane: Lane::ZERO,
                start,
                length,
            },
        });
        self.receive_control(&control, now);
    }
}

/// karyos#1483 (PR #1488): `SenderRole::serve_repairs` already holds the
/// `&Outbound` at `self.publications[index]` for each publication in its loop,
/// so checking guard closure directly avoids re-scanning `self.publications`
/// via `applied_close` on idle trusted publications (note that authenticated
/// publications still scan `self.publication_auth` by `(endpoint, alias)`).
/// Over `PUB_COUNT` idle trusted publications on distinct aliases, one idle
/// duty cycle must perform zero `applied_close` calls and zero outbound scans
/// rather than `PUB_COUNT` calls and `PUB_COUNT * (PUB_COUNT + 1) / 2` scans.
#[test]
fn idle_serve_repairs_does_not_rescan_outbound_entries_via_applied_close() {
    use karyos_sys::log_buffer::AppendOptions;

    const PUB_COUNT: usize = 24;
    let mut harness = MultiPubHarness::new(PUB_COUNT);
    let t_ctrl1 = harness.establish_all(T0);

    // Nonempty repair control 1: prove `serve_repairs` actively serves a
    // valid NAK for an open publication on the last alias, verifying exact
    // alias, term, range, and payload for both first send and repair.
    let last = PUB_COUNT - 1;
    let payload_last_first = [0x5Au8; 1000];
    let _ = harness.logs[last].publications[0]
        .append(&payload_last_first, AppendOptions::default())
        .unwrap();
    let before_first = harness.frame_count();
    let _ = harness.duty(t_ctrl1);
    let first_data = decode_data_frames(&harness.frames_since(before_first));
    assert_eq!(
        first_data,
        vec![expected_data_frame(
            harness.aliases[last],
            0,
            &payload_last_first
        )],
        "control 1 must transmit exact first DATA for the last alias before testing repair"
    );

    let before_repair = harness.frame_count();
    let counters_before_repair = harness.sender.counters();
    harness.nak(last, 0, 1056, t_ctrl1 + 1_000);
    let _ = harness.duty(t_ctrl1 + 1_000);
    let repair_data = decode_data_frames(&harness.frames_since(before_repair));
    assert_eq!(
        repair_data,
        vec![expected_data_frame(
            harness.aliases[last],
            0,
            &payload_last_first
        )],
        "control 1 must emit exact repair DATA for the open last alias"
    );
    assert_eq!(
        harness.sender.counters().naks,
        counters_before_repair.naks + 1
    );
    assert_eq!(
        harness.sender.counters().repairs,
        counters_before_repair.repairs + 1
    );

    // Run one settling duty so no periodic heartbeats or controls are due,
    // then measure a single strictly idle duty cycle across all PUB_COUNT
    // trusted publications with zero pending work.
    let t_settle = t_ctrl1 + 2_000;
    let _ = harness.duty(t_settle);

    let _ = harness.sender.take_applied_close_stats();
    let cycles_before = harness.sender.duty_cycles();
    let cursor_before = harness.sender.repair_cursor();
    let frames_before_idle = harness.frame_count();
    let counters_before_idle = harness.sender.counters();

    let t_idle = t_settle + 1_000;
    let idle_work = harness.duty(t_idle);
    let (measured_calls, measured_scans) = harness.sender.take_applied_close_stats();

    // Prove the idle duty actually executed `serve_repairs` with zero work.
    assert_eq!(harness.sender.publications.len(), PUB_COUNT);
    assert_eq!(idle_work, 0, "idle duty must perform zero work");
    assert_eq!(
        harness.sender.duty_cycles(),
        cycles_before + 1,
        "idle duty must advance sender duty cycle count"
    );
    assert_eq!(
        harness.sender.repair_cursor(),
        (cursor_before + 1) % PUB_COUNT,
        "idle duty must step serve_repairs cursor"
    );
    assert!(
        harness.frames_since(frames_before_idle).is_empty(),
        "idle duty must emit zero wire frames"
    );
    assert_eq!(
        harness.sender.counters(),
        counters_before_idle,
        "idle duty must leave sender counters unchanged"
    );

    // Nonempty repair control 2: queue repairs on both publication 0 (open)
    // and publication `last` (closed), then prove the closed publication
    // cancels its queued repair and emits zero frames after closure while
    // the open sibling still serves its exact queued repair.
    let t_ctrl2 = t_idle + 1_000;
    let payload_first = [0xA5u8; 1000];
    let payload_last_second = [0x3Cu8; 1000];
    let _ = harness.logs[0].publications[0]
        .append(&payload_first, AppendOptions::default())
        .unwrap();
    let _ = harness.logs[last].publications[0]
        .append(&payload_last_second, AppendOptions::default())
        .unwrap();
    let before_ctrl2_first = harness.frame_count();
    let _ = harness.duty(t_ctrl2);
    let ctrl2_first_data = decode_data_frames(&harness.frames_since(before_ctrl2_first));
    assert_eq!(
        ctrl2_first_data,
        vec![
            expected_data_frame(harness.aliases[0], 0, &payload_first),
            expected_data_frame(harness.aliases[last], 1056, &payload_last_second),
        ],
        "control 2 must transmit exact first DATA for both publication 0 and publication last"
    );

    let saved_budget = harness.sender.repair.budget;
    harness.sender.repair.budget.loads = 0;

    let counters_before_queue = harness.sender.counters();
    harness.nak(0, 0, 1056, t_ctrl2 + 1_000);
    harness.nak(last, 1056, 1056, t_ctrl2 + 1_000);
    let _ = harness.duty(t_ctrl2 + 1_000);
    assert_eq!(
        harness.sender.counters().naks,
        counters_before_queue.naks + 2
    );
    assert_eq!(
        harness.sender.counters().repairs,
        counters_before_queue.repairs
    );

    let before_close = harness.frame_count();
    let closed = karyos_sys::guard::close(&harness.words[last].words()[0]).unwrap();
    assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
    let _ = harness.duty(t_ctrl2 + 2_000);
    assert_eq!(harness.cells[last].try_read().unwrap().epoch, 3);

    let before_ctrl2_serve = harness.frame_count();
    let counters_before_ctrl2_serve = harness.sender.counters();
    harness.sender.repair.budget = saved_budget;
    let _ = harness.duty(t_ctrl2 + 3_000);

    let post_close_frames = harness.frames_since(before_close);
    let closed_alias_frames: Vec<_> = post_close_frames
        .iter()
        .filter(|frame| trusted_frame_alias(frame) == Some(harness.aliases[last]))
        .collect();
    assert!(
        closed_alias_frames.is_empty(),
        "closed alias {:?} must emit zero wire frames after closure; got {closed_alias_frames:?}",
        harness.aliases[last]
    );

    let ctrl2_repair_data = decode_data_frames(&harness.frames_since(before_ctrl2_serve));
    let counters_after_ctrl2 = harness.sender.counters();
    assert_eq!(
        ctrl2_repair_data,
        vec![expected_data_frame(harness.aliases[0], 0, &payload_first)],
        "control 2 must serve only the open sibling's exact queued repair"
    );
    assert_eq!(
        counters_after_ctrl2.repairs,
        counters_before_ctrl2_serve.repairs + 1
    );
    assert_eq!(
        counters_after_ctrl2.repairs_cancelled,
        counters_before_ctrl2_serve.repairs_cancelled + 1
    );

    // Regression assertion: one idle duty over PUB_COUNT trusted publications
    // with zero pending work must not re-scan `self.publications` through
    // `applied_close`. Without the direct guard check in `serve_repairs`,
    // `incarnation_aborting` -> `applied_close` runs for each outbound entry,
    // measuring `PUB_COUNT` calls and `PUB_COUNT * (PUB_COUNT + 1) / 2` scans.
    let expected_calls = 0u64;
    let expected_scans = 0u64;
    let quadratic_scans = u64::try_from(PUB_COUNT * (PUB_COUNT + 1) / 2).unwrap();
    assert_eq!(
        (measured_calls, measured_scans),
        (expected_calls, expected_scans),
        "idle serve_repairs over {PUB_COUNT} trusted publications repeated applied_close lookups: measured calls={measured_calls}, scans={measured_scans} vs expected calls={expected_calls}, scans={expected_scans} (full O(N^2) scan is {quadratic_scans})"
    );
}

/// karyos#1483: `SenderRole::serve_repairs` must resolve authenticated
/// abort state in `self.publication_auth` by `(endpoint, alias)` rather than
/// by the outbound index in `self.publications`. When `publication_auth` is
/// sparse and registered in a different order than `self.publications`:
/// - an unauthenticated open publication at outbound index 0 is not cancelled
///   even though `publication_auth[0]` belongs to an aborting publication,
/// - an authenticated open publication at outbound index 1 still serves its
///   queued repair, and
/// - an authenticated publication at outbound index 2 (past `publication_auth`
///   length) whose guard remains open still cancels its queued repair once
///   marked aborting via `request_abort`.
#[test]
fn serve_repairs_checks_sparse_publication_auth_by_alias_not_outbound_index() {
    use super::super::publish_auth::AbortAuthority;
    use crate::authority::Ed25519Signer;
    use karyos_protocol::network::authenticated::{GUARD_CLOSED, SessionAbort};
    use karyos_sys::log_buffer::AppendOptions;

    const ABORT_KEY_ID: u32 = 10;
    const ABORT_AUTHORITY_ID: u64 = 42;
    const ABORT_GUARD_ID: u64 = 11;

    let mut harness = MultiPubHarness::new(3);
    let t_send = harness.establish_all(T0);

    let payload0 = [0xA1u8; 1000];
    let payload1 = [0xB2u8; 1000];
    let payload2 = [0xC3u8; 1000];
    let _ = harness.logs[0].publications[0]
        .append(&payload0, AppendOptions::default())
        .unwrap();
    let _ = harness.logs[1].publications[0]
        .append(&payload1, AppendOptions::default())
        .unwrap();
    let _ = harness.logs[2].publications[0]
        .append(&payload2, AppendOptions::default())
        .unwrap();

    let before_first = harness.frame_count();
    let _ = harness.duty(t_send);
    assert_eq!(
        decode_data_frames(&harness.frames_since(before_first)),
        vec![
            expected_data_frame(harness.aliases[0], 0, &payload0),
            expected_data_frame(harness.aliases[1], 0, &payload1),
            expected_data_frame(harness.aliases[2], 0, &payload2),
        ],
        "first send must emit exact DATA for all three publications"
    );

    // Queue repairs on all three publications before enabling repair budget.
    let saved_budget = harness.sender.repair.budget;
    harness.sender.repair.budget.loads = 0;
    let counters_before_queue = harness.sender.counters();
    harness.nak(0, 0, 1056, t_send + 1_000);
    harness.nak(1, 0, 1056, t_send + 1_000);
    harness.nak(2, 0, 1056, t_send + 1_000);
    let _ = harness.duty(t_send + 1_000);
    assert_eq!(
        harness.sender.counters().naks,
        counters_before_queue.naks + 3
    );
    assert_eq!(
        harness.sender.counters().repairs,
        counters_before_queue.repairs
    );

    // Populate `publication_auth` sparsely and out of outbound order:
    // - `publication_auth[0]` -> outbound index 2 (will abort with open guard)
    // - `publication_auth[1]` -> outbound index 1 (stays open)
    // - outbound index 0 has no `publication_auth` entry at all.
    harness
        .sender
        .authenticate_publication(test_publication_auth(
            harness.aliases[2],
            harness.identities[2],
        ));
    harness
        .sender
        .authenticate_publication(test_publication_auth(
            harness.aliases[1],
            harness.identities[1],
        ));

    let signer = Ed25519Signer::from_seed(&[17; 32]);
    let verifier = signer.verifier();
    harness.sender.set_abort_authority(
        ENDPOINT,
        harness.aliases[2],
        AbortAuthority::new(signer, ABORT_KEY_ID, ABORT_AUTHORITY_ID),
    );
    harness
        .sender
        .set_abort_guard(ENDPOINT, harness.aliases[2], ABORT_GUARD_ID);
    assert!(harness.sender.request_abort(
        ENDPOINT,
        harness.aliases[2],
        GUARD_CLOSED,
        ABORT_GUARD_ID,
        3,
        t_send + 2_000,
    ));

    // Guard on outbound index 2 remains open so cancellation depends solely
    // on `authenticated_incarnation_aborting`, not `outbound_guard_closed`.
    assert!(
        !harness.sender.publications[2]
            .guard_gate()
            .unwrap()
            .guard_closed(),
        "sparse auth control requires outbound index 2's guard gate to stay open"
    );

    let before_serve = harness.frame_count();
    let counters_before_serve = harness.sender.counters();
    harness.sender.repair.budget = saved_budget;
    let _ = harness.duty(t_send + 2_000);

    let serve_frames = harness.frames_since(before_serve);
    let mut repaired = decode_data_frames(&serve_frames);
    repaired.sort_by_key(|frame| frame.alias.stream_id);
    assert_eq!(
        repaired,
        vec![
            expected_data_frame(harness.aliases[0], 0, &payload0),
            expected_data_frame(harness.aliases[1], 0, &payload1),
        ],
        "sparse auth control must serve exact repairs for open outbound 0 and 1 only"
    );
    assert!(
        serve_frames
            .iter()
            .all(|frame| trusted_frame_alias(frame) != Some(harness.aliases[2])),
        "aborted authenticated outbound index 2 must emit no trusted DATA or control frames"
    );

    let non_data_frames: Vec<_> = serve_frames
        .iter()
        .filter(|frame| classify(&frame.bytes).is_err())
        .collect();
    assert_eq!(
        non_data_frames.len(),
        1,
        "aborted authenticated outbound index 2 must emit one signed SESSION_ABORT; got {non_data_frames:?}"
    );
    assert_signed_abort(
        non_data_frames[0],
        ABORT_KEY_ID,
        &verifier,
        SessionAbort {
            alias: harness.aliases[2],
            identity: harness.identities[2],
            authority_id: ABORT_AUTHORITY_ID,
            guard_id: ABORT_GUARD_ID,
            guard_epoch: 3,
            reason: GUARD_CLOSED,
        },
    );

    let counters_after_serve = harness.sender.counters();
    assert_eq!(
        counters_after_serve.repairs,
        counters_before_serve.repairs + 2
    );
    assert_eq!(
        counters_after_serve.repairs_cancelled,
        counters_before_serve.repairs_cancelled + 1
    );
}

/// karyos#1483 (guards-and-abort.md, Session abort): an authenticated guarded
/// publication with a preceding lane `AbortCause::Fault` must:
/// 1. keep the incarnation open and emit no abort while the guard stays open,
/// 2. preserve fault provenance and transmit a signed `SESSION_ABORT` with the
///    applied closed epoch when a valid guard close is applied, and
/// 3. preserve fault provenance and retire interrupted without inventing an
///    epoch or transmitting a `SESSION_ABORT` when a corrupt guard word (both
///    epoch 0 and a non-zero epoch with invalid parity) closes the gate.
#[test]
fn an_authenticated_faulted_lane_handles_valid_guard_close_and_corrupt_epoch() {
    use super::super::publish_auth::AbortAuthority;
    use crate::authority::Ed25519Signer;
    use crate::guard_gate::AbortCause;
    use karyos_io::backend::{
        Authority, BackendEpoch, Exposure, GateDecision, RouteId, SenderGate, SenderToken,
    };
    use karyos_io::lanes::LaneGate;
    use karyos_protocol::network::authenticated::{GUARD_CLOSED, SessionAbort};

    const ABORT_KEY_ID: u32 = 10;
    const ABORT_AUTHORITY_ID: u64 = 42;
    const ABORT_GUARD_ID: u64 = 11;

    #[derive(Clone, Copy)]
    enum Outcome {
        OpenControl,
        ValidGuardClose,
        CorruptWord(u64),
    }

    let run = |outcome: Outcome| {
        let mut harness = GuardedHarness::new(AgentConfig::default(), true, false);
        harness.establish(T0);

        harness
            .sender
            .authenticate_publication(test_publication_auth(alias(), identity()));
        let signer = Ed25519Signer::from_seed(&[9; 32]);
        let verifier = signer.verifier();
        harness.sender.set_abort_authority(
            ENDPOINT,
            alias(),
            AbortAuthority::new(signer, ABORT_KEY_ID, ABORT_AUTHORITY_ID),
        );
        harness
            .sender
            .set_abort_guard(ENDPOINT, alias(), ABORT_GUARD_ID);

        // Latch `AbortCause::Fault` on lane 0 before any guard close.
        {
            let outbound = harness
                .sender
                .publications
                .iter_mut()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate_mut().unwrap();
            gate.flushing(0);
            let tokens = [SenderToken::new(999)];
            let lengths = [64u16];
            let exposure = Exposure {
                authority: Authority::FIRST,
                route: RouteId::new(BackendEpoch::FIRST, 0, core::num::NonZeroU32::MIN),
                epoch: BackendEpoch::FIRST,
                tokens: &tokens,
                lengths: &lengths,
            };
            assert_eq!(gate.check(&exposure), GateDecision::Deny);
            assert_eq!(gate.abort_cause(0), Some(AbortCause::Fault));
            assert!(!gate.guard_closed());
            assert_eq!(gate.applied_epoch(), 0);
        }

        let quiet_frames = harness.frame_count();
        let quiet_counters = harness.sender.counters();

        match outcome {
            Outcome::OpenControl => {}
            Outcome::ValidGuardClose => {
                let closed = karyos_sys::guard::close(&harness.word.words()[0]).unwrap();
                assert_eq!(closed, karyos_sys::guard::Closed::Now { epoch: 3 });
            }
            Outcome::CorruptWord(word) => {
                assert!(karyos_sys::guard::decode(word).is_err());
                harness.word.words()[0].store(word, Ordering::Release);
            }
        }

        // First duty applies the guard transition in `between_gates`; second
        // duty runs `abort_closed_guards` and `send_aborts`.
        harness.duty(T0 + 10);
        harness.duty(T0 + 11);

        let after_frames = harness.frames_since(quiet_frames);
        let after_counters = harness.sender.counters();

        // Fault provenance on lane 0 must remain intact in all cases.
        {
            let outbound = harness
                .sender
                .publications
                .iter()
                .find(|outbound| outbound.serves(ENDPOINT) && outbound.alias() == alias())
                .unwrap();
            let gate = outbound.guard_gate().unwrap();
            assert_eq!(gate.abort_cause(0), Some(AbortCause::Fault));
            match outcome {
                Outcome::OpenControl => {
                    assert!(!gate.guard_closed());
                    assert_eq!(gate.applied_epoch(), 0);
                    assert_eq!(harness.cell.try_read().unwrap().epoch, 0);
                }
                Outcome::ValidGuardClose => {
                    assert!(gate.guard_closed());
                    assert_eq!(gate.applied_epoch(), 3);
                    assert_eq!(harness.cell.try_read().unwrap().epoch, 3);
                    assert_eq!(harness.cell.try_read().unwrap().in_flight, 0);
                }
                Outcome::CorruptWord(_) => {
                    assert!(gate.guard_closed());
                    assert_eq!(gate.applied_epoch(), 0);
                    assert!(gate.counts().corrupt >= 1);
                    assert_eq!(harness.cell.try_read().unwrap().epoch, 0);
                }
            }
        }

        match outcome {
            Outcome::OpenControl => {
                assert!(!harness.sender.incarnation_aborting(ENDPOINT, alias()));
                assert!(!harness.sender.establishment_blocked(ENDPOINT, alias()));
                assert!(
                    after_frames.is_empty(),
                    "fault-only open control must emit no SESSION_ABORT; got {after_frames:?}"
                );
                assert_eq!(after_counters.aborts_sent, quiet_counters.aborts_sent);
                assert_eq!(
                    after_counters.aborts_unrequested,
                    quiet_counters.aborts_unrequested
                );
                assert_eq!(
                    after_counters.aborts_interrupted,
                    quiet_counters.aborts_interrupted
                );
                assert_eq!(harness.sender.pending_aborts(), 0);
            }
            Outcome::ValidGuardClose => {
                assert!(harness.sender.incarnation_aborting(ENDPOINT, alias()));
                assert!(harness.sender.establishment_blocked(ENDPOINT, alias()));
                assert_eq!(
                    after_frames.len(),
                    1,
                    "faulted lane with valid guard close must emit one signed SESSION_ABORT; got {after_frames:?}"
                );
                assert_signed_abort(
                    &after_frames[0],
                    ABORT_KEY_ID,
                    &verifier,
                    SessionAbort {
                        alias: alias(),
                        identity: identity(),
                        authority_id: ABORT_AUTHORITY_ID,
                        guard_id: ABORT_GUARD_ID,
                        guard_epoch: 3,
                        reason: GUARD_CLOSED,
                    },
                );
                assert_eq!(after_counters.aborts_sent, quiet_counters.aborts_sent + 1);
                assert_eq!(
                    after_counters.aborts_unrequested,
                    quiet_counters.aborts_unrequested
                );
                assert_eq!(
                    after_counters.aborts_interrupted,
                    quiet_counters.aborts_interrupted
                );
                assert_eq!(harness.sender.pending_aborts(), 1);
            }
            Outcome::CorruptWord(word) => {
                assert!(harness.sender.incarnation_aborting(ENDPOINT, alias()));
                assert!(harness.sender.establishment_blocked(ENDPOINT, alias()));
                assert!(
                    after_frames.is_empty(),
                    "faulted lane with corrupt guard word {word:#x} must not emit SESSION_ABORT; got {after_frames:?}"
                );
                assert_eq!(after_counters.aborts_sent, quiet_counters.aborts_sent);
                assert_eq!(
                    after_counters.aborts_unrequested,
                    quiet_counters.aborts_unrequested + 1
                );
                assert_eq!(
                    after_counters.aborts_interrupted,
                    quiet_counters.aborts_interrupted + 1
                );
                assert_eq!(harness.sender.pending_aborts(), 0);
            }
        }
    };

    run(Outcome::OpenControl);
    run(Outcome::ValidGuardClose);
    run(Outcome::CorruptWord(0));
    run(Outcome::CorruptWord((3u64 << 1) | 1));
}
