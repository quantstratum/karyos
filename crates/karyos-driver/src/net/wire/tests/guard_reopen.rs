// SPDX-License-Identifier: Apache-2.0

//! An authenticated publication whose guard closes and opens again: the close
//! ends its incarnation, not the publication (`quantstratum-docs:
//! karyos/design/guards-and-abort.md`, When it is created).

use super::*;

use karyos_client::{ClientPublication, HeapTerms, OfferOutcome};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::guard::Closed;
use karyos_sys::log_buffer::{Role, SealReason};

use crate::agents::AgentConfig;
use crate::embedded::{AggregateHandle, StreamHandle};
use crate::guards::GuardHandle;
use crate::net::{NetworkGuard, NetworkPublicationState};
use crate::sessions::receive::SessionConfig;

const MS: u64 = 1_000_000;
const QUARANTINE: Duration = Duration::from_millis(20);

/// [`keyed`] with a short alias quarantine and image liveness.
fn quick(files: &[(&'static str, String)]) -> EmbeddedDriver {
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            agents: AgentConfig {
                sessions: SessionConfig {
                    alias_quarantine: 20 * MS,
                    ..SessionConfig::default()
                },
                image_liveness_timeout: 300 * MS,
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

/// A publication under a guard of its own driver, and its receiver.
struct Pair {
    publisher: EmbeddedDriver,
    subscriber: EmbeddedDriver,
    guard: GuardHandle,
    handle: AggregateHandle,
    /// The image that the receiver read last.
    image: Option<u64>,
}

impl Pair {
    /// Established. With `signs` the channel names an authority, and the
    /// publisher has its signing key.
    fn new(signs: bool) -> Self {
        let security = Security::Authenticated(auth(signs.then(|| authority(control()))));
        let mut subscriber = quick(&subscriber_files());
        subscriber
            .add_network_subscription_as(
                STREAM,
                &udp(Destination::Unicast(ANY_PORT), security),
                identity(RECEIVER),
            )
            .unwrap();
        let to = subscriber.network_subscription_address(STREAM).unwrap();
        let mut publisher = quick(&publisher_files());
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
        }
    }

    fn lane(&self) -> StreamHandle {
        self.handle.lane(Lane::ZERO).unwrap()
    }

    fn state(&self) -> Option<NetworkPublicationState> {
        self.publisher.network_publication_state(&self.handle)
    }

    fn until(&mut self, mut done: impl FnMut(&mut EmbeddedDriver, &mut EmbeddedDriver) -> bool) {
        let reached = pump(
            &mut [&mut self.publisher, &mut self.subscriber],
            |drivers| {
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
        let lane = pair.lane();
        let mut publication = pair.publisher.publication(lane).unwrap();
        for incarnation in 2..4 {
            pair.deliver(&mut publication);
            drop(publication);
            let epoch = pair.close();
            pair.gone();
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
