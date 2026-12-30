// SPDX-License-Identifier: Apache-2.0

//! An authenticated publication whose guard closes and opens again: the close
//! ends its incarnation, not the publication (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, When it is created).

use super::*;

use std::net::UdpSocket;

use karyos_client::{ClientPublication, HeapTerms, OfferOutcome};
use karyos_protocol::lanes::drr::Budget;
use karyos_protocol::protection::hmac_sha256::Domain;
use karyos_sys::guard::Closed;
use karyos_sys::log_buffer::{Role, SealReason};

use crate::agents::AgentConfig;
use crate::embedded::{AggregateHandle, StreamHandle};
use crate::guard_ack::SenderAck;
use crate::guards::GuardHandle;
use crate::net::e2e::stepped_clock;
use crate::net::{NetworkGuard, NetworkPublicationState};
use crate::sessions::receive::SessionConfig;

mod in_flight;

const MS: u64 = 1_000_000;
const QUARANTINE: Duration = Duration::from_millis(20);

/// The envelope domain of a signed SESSION_ABORT (ADR-0086 section 2).
const ABORT: u8 = 3;

/// [`keyed`] with a short alias quarantine. The image liveness, which is also
/// how long an abort waits for its ACK, is the default: a pause of a loaded host
/// ends neither. A receiver verifies one abort in a duty cycle, so of two that
/// arrive together one completes only with its resend.
fn quick(files: &[(&'static str, String)]) -> EmbeddedDriver {
    let agents = AgentConfig::default();
    tuned(files, agents.image_liveness_timeout, agents.publications)
}

/// [`quick`] with this image liveness, which is also how long an abort waits
/// for its ACK, and room for this many publications.
fn tuned(files: &[(&'static str, String)], liveness: u64, publications: usize) -> EmbeddedDriver {
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            agents: AgentConfig {
                sessions: SessionConfig {
                    alias_quarantine: 20 * MS,
                    ..SessionConfig::default()
                },
                image_liveness_timeout: liveness,
                publications,
                ..AgentConfig::default()
            },
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let (keys, state) = dirs(&borrowed(files));
    let report = driver
        .start_wire_keys_at(Box::new(keys) as Dir, Box::new(state) as Dir, wall)
        .unwrap();
    assert!(!report.alarm(), "{report:?}");
    driver
}

/// The image liveness of a relayed receiver, which is also how long it answers a
/// repeated abort without looking at it again.
const REMEMBERED: Duration = Duration::from_secs(2);

/// Between the publisher and the receiver: it passes everything on and keeps a
/// copy of what the publisher sent. Deaf, it loses what the receiver sends.
struct Relay {
    socket: UdpSocket,
    subscriber: SocketAddr,
    publisher: Option<SocketAddr>,
    deaf: bool,
    sent: Vec<Vec<u8>>,
}

impl Relay {
    fn new(subscriber: SocketAddr) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            subscriber,
            publisher: None,
            deaf: false,
            sent: Vec::new(),
        }
    }

    fn step(&mut self) {
        let mut buffer = [0_u8; 9000];
        while let Ok((length, from)) = self.socket.recv_from(&mut buffer) {
            let bytes = &buffer[..length];
            if from != self.subscriber {
                self.publisher = Some(from);
                self.sent.push(bytes.to_vec());
                let _ = self.socket.send_to(bytes, self.subscriber);
            } else if let Some(publisher) = self.publisher.filter(|_| !self.deaf) {
                let _ = self.socket.send_to(bytes, publisher);
            }
        }
    }
}

/// A publication under a guard of its own driver, and its receiver.
struct Pair {
    publisher: EmbeddedDriver,
    subscriber: EmbeddedDriver,
    guard: GuardHandle,
    handle: AggregateHandle,
    /// The image that the receiver read last.
    image: Option<u64>,
    relay: Option<Relay>,
}

impl Pair {
    /// Established. With `signs` the channel names an authority, and the
    /// publisher has its signing key.
    fn new(signs: bool) -> Self {
        Self::between(
            signs,
            quick(&publisher_files()),
            quick(&subscriber_files()),
            false,
        )
    }

    /// Signing, through a [`Relay`]. The publisher has room for one
    /// publication, so for one abort, and an abort waits ten seconds for its
    /// ACK: far longer than the quarantine.
    fn relayed() -> Self {
        Self::between(
            true,
            tuned(&publisher_files(), 10_000 * MS, 1),
            tuned(
                &subscriber_files(),
                u64::try_from(REMEMBERED.as_nanos()).unwrap(),
                AgentConfig::default().publications,
            ),
            true,
        )
    }

    fn between(
        signs: bool,
        mut publisher: EmbeddedDriver,
        mut subscriber: EmbeddedDriver,
        relayed: bool,
    ) -> Self {
        let security = Security::Authenticated(auth(signs.then(|| authority(control()))));
        subscriber
            .add_network_subscription_as(
                STREAM,
                &udp(Destination::Unicast(ANY_PORT), security),
                identity(RECEIVER),
            )
            .unwrap();
        let to = subscriber.network_subscription_address(STREAM).unwrap();
        let relay = relayed.then(|| Relay::new(to));
        let to = relay
            .as_ref()
            .map_or(to, |relay| relay.socket.local_addr().unwrap());
        let guard = publisher.add_guard("authenticated").unwrap();
        assert_eq!(publisher.reopen_guard(guard, 1, 1), Ok(2));
        let mut config = aggregate(STREAM);
        config.stream.buffer.spare_slots = 4;
        let handle = publisher
            .add_guarded_network_publication(
                config,
                &udp(Destination::Unicast(to), security),
                NetworkGuard {
                    guard,
                    messages: 4,
                    rate: None,
                },
            )
            .unwrap();
        Self {
            publisher,
            subscriber,
            guard,
            handle,
            image: None,
            relay,
        }
    }

    fn sender(&self) -> crate::agents::roles::SenderCounters {
        let net = self.publisher.net.as_ref().unwrap();
        net.sender_counters().unwrap()
    }

    fn receiver(&self) -> crate::agents::roles::ReceiverCounters {
        let net = self.subscriber.net.as_ref().unwrap();
        net.receiver_counters().unwrap()
    }

    fn lane(&self) -> StreamHandle {
        self.handle.lane(Lane::ZERO).unwrap()
    }

    fn state(&self) -> Option<NetworkPublicationState> {
        self.publisher.network_publication_state(&self.handle)
    }

    fn until(&mut self, mut done: impl FnMut(&mut EmbeddedDriver, &mut EmbeddedDriver) -> bool) {
        let relay = &mut self.relay;
        let reached = pump(
            &mut [&mut self.publisher, &mut self.subscriber],
            |drivers| {
                if let Some(relay) = relay {
                    relay.step();
                }
                let [publisher, subscriber] = drivers else {
                    unreachable!("two drivers");
                };
                done(publisher, subscriber)
            },
        );
        assert!(
            reached,
            "{}",
            self.publisher.net.as_ref().unwrap().agent_counters()
        );
    }

    fn wait(&mut self, time: Duration) {
        let start = std::time::Instant::now();
        self.until(|_, _| start.elapsed() >= time);
    }

    /// Four messages over `lane`, each at the receiver once and in order, in a
    /// new image.
    fn deliver(&mut self, lane: &mut ClientPublication<HeapTerms>) {
        let old = self.image;
        let mut image = None;
        self.until(|_, subscriber| {
            image = subscriber
                .network_image(STREAM, 1)
                .filter(|image| Some(image.registration()) != old);
            image.is_some()
        });
        let image = image.unwrap();
        self.image = Some(image.registration());
        let mut reader = self
            .subscriber
            .subscribe_aggregate(&image, Role::Required)
            .unwrap();
        let (mut sent, mut seen) = (0_u32, 0_u32);
        self.until(|_, _| {
            while sent < 4 {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let budget = Budget {
                work: 64,
                bytes: 1 << 20,
            };
            let _ = reader.poll(
                |bytes, _, _| {
                    assert_eq!(bytes, seen.to_le_bytes());
                    seen += 1;
                },
                budget,
            );
            let _ = lane.poll_outcomes(64, |_, _| {}).unwrap();
            seen == 4
        });
    }

    /// Closes the guard and waits until the lane is sealed and the old session
    /// has ended for good. Returns the closed epoch.
    fn close(&mut self) -> u64 {
        let open = self.publisher.guard_state(self.guard).unwrap().epoch;
        let ended = self.ends();
        let Closed::Now { epoch } = self.publisher.close_guard(self.guard, open).unwrap() else {
            panic!("not closed");
        };
        let lane = self.lane();
        self.until(|publisher, _| {
            let sender = publisher.net.as_ref().unwrap().sender_counters().unwrap();
            sender.aborts_completed + sender.aborts_interrupted > ended
                && publisher.seal_reason(lane) == Ok(Some(SealReason::GuardClosed))
        });
        epoch
    }

    /// How many aborts of the sender have ended.
    fn ends(&self) -> u64 {
        let sender = self.publisher.net.as_ref().unwrap().sender_counters();
        let sender = sender.unwrap();
        sender.aborts_completed + sender.aborts_interrupted
    }

    /// Waits until the sender has given the old incarnation back.
    fn gone(&mut self) {
        let registration = self.handle.registration();
        self.until(|publisher, _| {
            let net = publisher.net.as_ref().unwrap();
            net.key_of(registration).is_none()
        });
    }

    /// The publication of the next incarnation.
    fn next(&mut self) -> ClientPublication<HeapTerms> {
        let lane = self.lane();
        let mut next = None;
        self.until(|publisher, _| match publisher.publication(lane) {
            Err(DriverError::GuardSealed { .. } | DriverError::QuarantinedAlias { .. }) => false,
            other => {
                next = Some(other.unwrap());
                true
            }
        });
        next.unwrap()
    }
}

/// The guard closes, the old session ends, and only long after that the guard
/// opens again: each time the publication comes back in its next incarnation, at
/// the same receiver, whether an authority signs its aborts or not.
#[test]
fn an_authenticated_publication_comes_back_when_its_guard_opens() {
    for signs in [false, true] {
        let mut pair = Pair::new(signs);
        let net = pair.subscriber.net.as_mut().unwrap();
        net.set_clock(stepped_clock::now);
        let lane = pair.lane();
        let mut publication = pair.publisher.publication(lane).unwrap();
        for incarnation in 2..4 {
            pair.deliver(&mut publication);
            drop(publication);
            let epoch = pair.close();
            pair.gone();
            if !signs {
                // With no abort the old image ends only by silence.
                stepped_clock::pass_liveness();
            }
            // Nobody opens it: nothing is dropped, and nothing is added.
            pair.wait(QUARANTINE * 5);
            assert_eq!(pair.state(), Some(NetworkPublicationState::Reincarnating));
            assert_eq!(pair.publisher.net.as_ref().unwrap().send_endpoints(), 1);
            assert!(matches!(
                pair.publisher.publication(lane),
                Err(DriverError::GuardNotOpen { .. })
            ));
            let _ = pair
                .publisher
                .reopen_guard(pair.guard, epoch, epoch)
                .unwrap();
            publication = pair.next();
            let identity = pair.publisher.trace_identity(lane).unwrap();
            assert_eq!(identity.incarnation, incarnation);
        }
        pair.deliver(&mut publication);
        assert_eq!(pair.state(), Some(NetworkPublicationState::Active));
    }
}

/// The host reads the acknowledgement for the first time long after the old
/// session ended: the sender that applied the close is still in it (karyos#1758).
#[test]
fn a_late_reader_finds_the_sender_that_applied_the_close() {
    let mut pair = Pair::new(false);
    let lane = pair.lane();
    let mut publication = pair.publisher.publication(lane).unwrap();
    pair.deliver(&mut publication);
    drop(publication);
    let epoch = pair.close();
    pair.gone();
    pair.wait(QUARANTINE * 2);
    for reopened in [false, true] {
        if reopened {
            let publisher = &mut pair.publisher;
            let _ = publisher.reopen_guard(pair.guard, epoch, epoch).unwrap();
            drop(pair.next());
        }
        let ack = pair.publisher.close_guard_ack(pair.guard, epoch).unwrap();
        assert_eq!(ack.effective(), Some(true), "{ack:?}");
        assert_eq!(ack.senders.len(), 1);
        let SenderAck::Applied { positions, .. } = ack.senders[0].1 else {
            panic!("{ack:?}");
        };
        assert!(positions[0] > 0, "{ack:?}");
    }
}

/// Removed between the close and the reopen, while the old session leaves or
/// after its quarantine: its endpoint is released and it does not come back.
#[test]
fn a_removal_after_the_close_is_final() {
    for late in [false, true] {
        let mut pair = Pair::new(true);
        let lane = pair.lane();
        let mut publication = pair.publisher.publication(lane).unwrap();
        pair.deliver(&mut publication);
        drop(publication);
        let epoch = pair.close();
        if late {
            pair.gone();
            pair.wait(QUARANTINE * 2);
        } else {
            let handle = pair.handle;
            pair.until(|publisher, _| {
                publisher.network_publication_state(&handle)
                    == Some(NetworkPublicationState::Reincarnating)
            });
            let net = pair.publisher.net.as_ref().unwrap();
            assert!(net.key_of(handle.registration()).is_some(), "still leaving");
        }
        pair.publisher.remove_aggregate(&pair.handle).unwrap();
        let _ = pair
            .publisher
            .reopen_guard(pair.guard, epoch, epoch)
            .unwrap();
        pair.until(|publisher, _| publisher.net.as_ref().unwrap().send_endpoints() == 0);
        pair.wait(QUARANTINE * 2);
        assert_eq!(pair.state(), None, "late {late}");
        assert!(pair.publisher.publication(lane).is_err());
        let net = pair.publisher.net.as_ref().unwrap();
        assert_eq!((net.publication_count(), net.send_endpoints()), (0, 0));
    }
}

/// A publisher that has the authority's signing key sends the abort of a guard
/// close, in the name of the guard of its channel, and its receiver acknowledges
/// it.
#[test]
fn a_guard_close_sends_the_abort_of_the_channels_authority() {
    let mut pair = Pair::new(true);
    let lane = pair.lane();
    let mut publication = pair.publisher.publication(lane).unwrap();
    pair.deliver(&mut publication);
    drop(publication);
    let _ = pair.close();
    let sender = pair.publisher.net.as_ref().unwrap().sender_counters();
    let sender = sender.unwrap();
    assert!(sender.aborts_sent >= 1, "{sender:?}");
    assert_eq!(
        (
            sender.aborts_completed,
            sender.aborts_interrupted,
            sender.aborts_unrequested
        ),
        (1, 0, 0),
        "{sender:?}"
    );
    let receiver = pair.subscriber.net.as_ref().unwrap().receiver_counters();
    assert_eq!(receiver.unwrap().images_closed_aborted, 1);
}

/// The guard opens again while the abort of its close still waits for an ACK
/// that was lost: the abort goes with its session, counted interrupted once. The
/// next incarnation takes nothing from it, neither its resends nor its place in
/// the table, and its receiver takes nothing from late frames of the old one.
#[test]
fn an_abort_without_its_ack_ends_with_its_session() {
    let mut pair = Pair::relayed();
    let lane = pair.lane();
    let mut publication = pair.publisher.publication(lane).unwrap();
    pair.deliver(&mut publication);
    drop(publication);
    let started = std::time::Instant::now();
    pair.relay.as_mut().unwrap().deaf = true;
    let open = pair.publisher.guard_state(pair.guard).unwrap().epoch;
    let Closed::Now { epoch } = pair.publisher.close_guard(pair.guard, open).unwrap() else {
        panic!("not closed");
    };
    // The receiver has applied it and the publisher does not know.
    pair.until(|publisher, subscriber| {
        let receiver = subscriber.net.as_ref().unwrap().receiver_counters();
        receiver.unwrap().images_closed_aborted == 1
            && publisher.seal_reason(lane) == Ok(Some(SealReason::GuardClosed))
    });
    assert_eq!(pair.ends(), 0, "{:?}", pair.sender());
    let _ = pair
        .publisher
        .reopen_guard(pair.guard, epoch, epoch)
        .unwrap();
    assert!(pair.publisher.publication(lane).is_err());
    pair.gone();
    let sender = pair.sender();
    assert!(started.elapsed() < Duration::from_secs(10), "too slow");
    assert_eq!(
        (sender.aborts_completed, sender.aborts_interrupted),
        (0, 1),
        "{sender:?}"
    );
    let relay = pair.relay.as_mut().unwrap();
    relay.deaf = false;
    let old = std::mem::take(&mut relay.sent);
    let of = |frames: &[Vec<u8>], domain: u8| {
        let of = frames.iter().filter(|bytes| bytes.get(10) == Some(&domain));
        of.count()
    };
    for domain in [Domain::Data as u8, Domain::SetupProof as u8, ABORT] {
        assert!(of(&old, domain) >= 1, "domain {domain}");
    }

    let mut publication = pair.next();
    pair.deliver(&mut publication);
    // Nothing of the old abort goes to the next incarnation's receiver.
    pair.wait(QUARANTINE * 5);
    assert_eq!(of(&pair.relay.as_ref().unwrap().sent, ABORT), 0);
    assert_eq!(pair.sender().aborts_resent, sender.aborts_resent);

    // Every frame of the old incarnation again, at a receiver with the next. It
    // has forgotten the abort by then, so it looks at it again.
    pair.wait(REMEMBERED);
    let image = |pair: &Pair| pair.subscriber.net.as_ref().unwrap().auth_image();
    let current = image(&pair);
    assert!(current.is_some_and(|(_, held, aborted)| held.incarnation == 2 && !aborted));
    let before = pair.receiver();
    let relay = pair.relay.as_ref().unwrap();
    for bytes in &old {
        relay.socket.send_to(bytes, relay.subscriber).unwrap();
    }
    pair.until(|_, subscriber| {
        let receiver = subscriber.net.as_ref().unwrap().receiver_counters();
        let setups = receiver.unwrap().setup_after_abort - before.setup_after_abort;
        let refused = receiver.unwrap().auth_rejected - before.auth_rejected;
        let aborts = receiver.unwrap().aborts_refused - before.aborts_refused;
        aborts >= 1
            && setups >= of(&old, Domain::SetupProof as u8) as u64
            && refused >= of(&old, Domain::Data as u8) as u64
    });
    pair.wait(QUARANTINE);
    let after = pair.receiver();
    assert_eq!(
        (after.data_committed, after.images_closed_aborted),
        (before.data_committed, 1),
        "{after:?}"
    );
    assert_eq!(image(&pair), current);

    // The next close has the only place in the table for its own abort.
    drop(publication);
    let epoch = pair.close();
    let sender = pair.sender();
    assert_eq!(
        (
            sender.aborts_sent,
            sender.aborts_completed,
            sender.aborts_interrupted,
            sender.aborts_unrequested
        ),
        (2, 1, 1, 0),
        "{sender:?}"
    );
    assert_eq!(pair.receiver().images_closed_aborted, 2);
    let _ = pair
        .publisher
        .reopen_guard(pair.guard, epoch, epoch)
        .unwrap();
    let mut publication = pair.next();
    pair.deliver(&mut publication);
}

/// One guard over two authenticated channels: its close ends both sessions, each
/// with an abort of its own that its receiver acknowledges, and both
/// publications come back when it opens.
#[test]
fn one_guard_closes_and_reopens_two_authenticated_channels() {
    let second = || ("4-1.key", channel_key(4, STREAM + 1));
    let mut files = publisher_files();
    files.push(second());
    let mut publisher = quick(&files);
    let mut files = subscriber_files();
    files.push(second());
    let mut subscriber = quick(&files);
    let guard = publisher.add_guard("both").unwrap();
    assert_eq!(publisher.reopen_guard(guard, 1, 1), Ok(2));
    let lanes = [(STREAM, 3), (STREAM + 1, 4)].map(|(stream, channel_key_id)| {
        let security = Security::Authenticated(AuthenticatedChannel {
            channel_key_id,
            ..auth(Some(authority(control())))
        });
        let from = udp(Destination::Unicast(ANY_PORT), security);
        subscriber
            .add_network_subscription_as(stream, &from, identity(RECEIVER))
            .unwrap();
        let to = subscriber.network_subscription_address(stream).unwrap();
        let mut config = aggregate(stream);
        config.stream.buffer.spare_slots = 4;
        let handle = publisher
            .add_guarded_network_publication(
                config,
                &udp(Destination::Unicast(to), security),
                NetworkGuard {
                    guard,
                    messages: 4,
                    rate: None,
                },
            )
            .unwrap();
        handle.lane(Lane::ZERO).unwrap()
    });
    let mut both = [&mut publisher, &mut subscriber];
    let images = |driver: &EmbeddedDriver| {
        [STREAM, STREAM + 1].map(|stream| {
            let image = driver.network_image(stream, 1);
            image.map(|image| image.registration())
        })
    };
    assert!(pump(&mut both, |d| images(d[1])
        .iter()
        .all(Option::is_some)));
    let first = images(both[1]);
    let Closed::Now { epoch } = both[0].close_guard(guard, 2).unwrap() else {
        panic!("not closed");
    };
    assert!(pump(&mut both, |d| {
        let sender = d[0].net.as_ref().unwrap().sender_counters().unwrap();
        sender.aborts_completed == 2
    }));
    let sender = both[0].net.as_ref().unwrap().sender_counters().unwrap();
    assert_eq!(
        (sender.aborts_interrupted, sender.aborts_unrequested),
        (0, 0),
        "{sender:?}"
    );
    let _ = both[0].reopen_guard(guard, epoch, epoch).unwrap();
    let mut next = [None, None];
    assert!(pump(&mut both, |d| {
        for (next, lane) in next.iter_mut().zip(lanes) {
            if next.is_none() {
                *next = d[0].publication(lane).ok();
            }
        }
        next.iter().all(Option::is_some)
    }));
    assert!(pump(&mut both, |d| {
        let now = images(d[1]);
        now.iter()
            .zip(&first)
            .all(|(now, old)| now.is_some() && now != old)
    }));
}

/// A publication that follows a remote guard has no lanes that a guard of this
/// driver can open: its close removes it, as before.
#[test]
fn a_remote_guard_close_removes_the_publication() {
    let (marks, commits) = (Mem::default(), Mem::default());
    let word = open_word(2);
    let ([mut publisher, mut subscriber, mut authority_driver], handle, _keys) =
        remotely_guarded_by(&marks, &commits, Arc::clone(&word), 5_000);
    let mut all = [&mut publisher, &mut subscriber, &mut authority_driver];
    assert!(pump(&mut all, |drivers| {
        drivers[1].network_image(STREAM, 1).is_some()
    }));
    word.words()[0].store(
        karyos_sys::guard::encode(karyos_sys::guard::GuardState {
            epoch: 3,
            open: false,
        })
        .unwrap(),
        karyos_sys::sync::Ordering::Release,
    );
    assert!(pump(&mut all, |drivers| {
        let state = drivers[0].network_publication_state(&handle);
        assert_ne!(state, Some(NetworkPublicationState::Reincarnating));
        state.is_none()
    }));
    assert_eq!(all[0].net.as_ref().unwrap().send_endpoints(), 0);
}
