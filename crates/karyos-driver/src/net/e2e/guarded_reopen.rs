// SPDX-License-Identifier: Apache-2.0

//! A guarded publication with a list of destinations that its guard closes and
//! opens again (ADR-0151, section 5; karyos#1702): the next incarnation serves
//! the destinations that the sender served last, and a quarantine that has not
//! passed keeps its deadline. No call of the driver takes such a publication yet,
//! so the tests let it through.

use std::time::Instant;

use super::destinations::destinations;
use super::*;
use crate::agents::data::{DestinationChange, RemovalReason};
use crate::guard_ack::{CloseAck, GuardSenderId};
use crate::guards::{GuardHandle, GuardRate};
use crate::membership::{PublicationRoles, Strategy};
use crate::net::{NetworkGuard, NetworkPublicationState};
use crate::sessions::receive::{Ignored, SessionConfig};
use karyos_sys::guard::Closed;
use karyos_sys::outcome_ring::Kind;

mod history;

type Lane0 = karyos_client::ClientPublication<HeapTerms>;

/// A driver whose aliases come back at once and whose images and removed
/// destinations go after `liveness`.
fn quick(liveness: u64) -> EmbeddedDriver {
    driver_with(
        ThreadingMode::Shared,
        AgentConfig {
            sessions: SessionConfig {
                alias_quarantine: 20 * MS,
                ..SessionConfig::default()
            },
            image_liveness_timeout: liveness,
            // Only silence retires an image here.
            idle_image_timeout: 60_000 * MS,
            ..fast_agents()
        },
    )
}

const LIVENESS: u64 = 300 * MS;

/// A receiver on a driver of its own.
struct Receiver {
    driver: EmbeddedDriver,
    address: SocketAddr,
    /// The image it read last.
    image: Option<u64>,
}

fn receiver() -> Receiver {
    let mut driver = quick(LIVENESS);
    let _ = driver
        .add_network_subscription(10, &channel(ANY_PORT, true))
        .unwrap();
    let address = bound(&driver, 10);
    Receiver {
        driver,
        address,
        image: None,
    }
}

/// Runs `a` and `receivers` until `done`.
fn run(
    a: &mut EmbeddedDriver,
    receivers: &mut [Receiver],
    mut done: impl FnMut(&mut EmbeddedDriver) -> bool,
) {
    let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(a)
        .chain(receivers.iter_mut().map(|receiver| &mut receiver.driver))
        .collect();
    pump(&mut all, |drivers| done(drivers[0]));
}

/// A guarded publication to a list.
struct Fan {
    a: EmbeddedDriver,
    guard: GuardHandle,
    publication: AggregateHandle,
}

fn guarded(guard: GuardHandle, rate: Option<GuardRate>) -> NetworkGuard {
    NetworkGuard {
        guard,
        messages: 4,
        rate,
    }
}

impl Fan {
    fn new(listed: &[SocketAddr], required: &[SocketAddr]) -> Self {
        Self::on(quick(LIVENESS), 1, listed, required, None)
    }

    fn on(
        mut a: EmbeddedDriver,
        lanes: usize,
        listed: &[SocketAddr],
        required: &[SocketAddr],
        rate: Option<GuardRate>,
    ) -> Self {
        let guard = a.add_guard("list").unwrap();
        assert_eq!(a.reopen_guard(guard, 1, 1), Ok(2));
        Self::under(a, guard, lanes, (listed, required), rate)
    }

    fn under(
        mut a: EmbeddedDriver,
        guard: GuardHandle,
        lanes: usize,
        (listed, required): (&[SocketAddr], &[SocketAddr]),
        rate: Option<GuardRate>,
    ) -> Self {
        a.guarded_destinations = true;
        let mut config = aggregate(10, 3, lanes);
        config.stream.buffer.spare_slots = 4;
        let publication = a
            .add_network(
                config,
                &destinations(listed, true),
                Some(guarded(guard, rate)),
                None,
                None,
                (required, None),
            )
            .unwrap();
        let mut fan = Self {
            a,
            guard,
            publication,
        };
        fan.active(&mut []);
        fan
    }

    fn state(&self) -> Option<NetworkPublicationState> {
        self.a.network_publication_state(&self.publication)
    }

    fn active(&mut self, receivers: &mut [Receiver]) {
        let publication = self.publication;
        run(&mut self.a, receivers, |a| {
            a.network_publication_state(&publication) == Some(NetworkPublicationState::Active)
        });
    }

    fn lane(&self) -> crate::embedded::StreamHandle {
        self.publication.lane(Lane::ZERO).unwrap()
    }

    /// Optional `listed` under `fc=max`: a slow one does not bound the others.
    fn fastest(listed: &[SocketAddr]) -> Self {
        // Long enough that a stopped receiver stays a member until its queue
        // is full, also on a loaded host.
        let mut a = quick(60_000 * MS);
        let guard = a.add_guard("list").unwrap();
        assert_eq!(a.reopen_guard(guard, 1, 1), Ok(2));
        a.guarded_destinations = true;
        let mut config = aggregate(10, 3, 1);
        config.stream.buffer.spare_slots = 4;
        let mut channel = destinations(listed, true);
        channel.flow_control = Some(karyos_protocol::channel::FlowControl::Max);
        let roles = PublicationRoles {
            strategy: Strategy::Max,
            required: Vec::new(),
            tags: Vec::new(),
        };
        let publication = a
            .add_network(
                config,
                &channel,
                Some(guarded(guard, None)),
                Some(Box::new(roles)),
                None,
                (&[], None),
            )
            .unwrap();
        let mut fan = Self {
            a,
            guard,
            publication,
        };
        fan.active(&mut []);
        fan
    }

    /// Offers messages until the sender has removed a destination, which one and
    /// why.
    fn removal(
        &mut self,
        receivers: &mut [Receiver],
        lane: &mut Lane0,
    ) -> (SocketAddr, RemovalReason) {
        let publication = self.publication;
        let mut removed = Vec::new();
        run(&mut self.a, receivers, |a| {
            let _ = lane.offer(&[7; 1000]);
            let _ = lane.poll_outcomes(64, |_, _| {}).unwrap();
            removed = a.network_removed_destinations(&publication);
            !removed.is_empty()
        });
        assert_eq!(removed.len(), 1, "{removed:?}");
        (removed[0].destination, removed[0].reason)
    }

    /// Reopens after a removal by the sender: only the first receiver is served.
    fn stays_out(mut self, receivers: &mut [Receiver], lane: Lane0) {
        drop(lane);
        let (epoch, _) = self.close(receivers);
        let mut lane = self.reopen(receivers, epoch);
        assert_eq!(self.served(), [receivers[0].address]);
        self.deliver(receivers, &mut lane, 8);
    }

    /// The destinations its sender serves.
    fn served(&mut self) -> Vec<SocketAddr> {
        shared(&mut self.a)
            .sender
            .destination_counters(0)
            .into_iter()
            .map(|(address, _)| address)
            .collect()
    }

    /// Asks for a change and waits for its answer.
    fn change(
        &mut self,
        receivers: &mut [Receiver],
        destination: SocketAddr,
        add: bool,
    ) -> DestinationChange {
        let publication = self.publication;
        if add {
            self.a.add_network_destination(&publication, destination)
        } else {
            self.a.remove_network_destination(&publication, destination)
        }
        .unwrap();
        let mut answers = Vec::new();
        run(&mut self.a, receivers, |a| {
            answers = a.take_network_destination_changes(&publication);
            !answers.is_empty()
        });
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, destination);
        answers[0].1
    }

    /// Closes the guard and waits until the close is effective and the lanes
    /// are sealed; no publication handle may be held.
    fn close(&mut self, receivers: &mut [Receiver]) -> (u64, CloseAck) {
        let open = self.a.guard_state(self.guard).unwrap().epoch;
        let Closed::Now { epoch } = self.a.close_guard(self.guard, open).unwrap() else {
            panic!("not closed");
        };
        (epoch, self.closed(receivers, epoch))
    }

    /// Waits until the close at `epoch` is effective and the lanes are sealed.
    fn closed(&mut self, receivers: &mut [Receiver], epoch: u64) -> CloseAck {
        let (guard, publication) = (self.guard, self.publication);
        let mut last = None;
        run(&mut self.a, receivers, |a| {
            let ack = a.close_guard_ack(guard, epoch).unwrap();
            let effective = ack.effective() == Some(true);
            last = Some(ack);
            effective
                && publication
                    .streams()
                    .all(|lane| a.seal_reason(lane) == Ok(Some(SealReason::GuardClosed)))
        });
        last.unwrap()
    }

    /// Opens the guard closed at `epoch` and waits for the next incarnation.
    fn reopen(&mut self, receivers: &mut [Receiver], epoch: u64) -> Lane0 {
        let _ = self.a.reopen_guard(self.guard, epoch, epoch).unwrap();
        self.next(receivers)
    }

    /// The next incarnation of a guard that is open again.
    fn next(&mut self, receivers: &mut [Receiver]) -> Lane0 {
        let lane = self.lane();
        let mut next = None;
        run(&mut self.a, receivers, |a| match a.publication(lane) {
            Err(DriverError::GuardSealed { .. } | DriverError::QuarantinedAlias { .. }) => false,
            other => {
                next = Some(other.unwrap());
                true
            }
        });
        // What a receiver has now is of the incarnation before: the sender of
        // this one has not run yet.
        for receiver in receivers.iter_mut() {
            receiver.image = receiver
                .driver
                .network_image(10, 3)
                .map(|image| image.registration());
        }
        self.active(receivers);
        next.unwrap()
    }

    /// Starts the reopen: the removal of the old sender is posted, and nothing
    /// has run since.
    fn leave(&mut self, receivers: &mut [Receiver], epoch: u64) {
        let _ = self.a.reopen_guard(self.guard, epoch, epoch).unwrap();
        let lane = self.lane();
        run(&mut self.a, receivers, |a| match a.publication(lane) {
            Err(DriverError::GuardSealed { .. }) => false,
            Err(DriverError::QuarantinedAlias { .. }) => true,
            other => panic!("{other:?}"),
        });
        assert_eq!(self.state(), Some(NetworkPublicationState::Reincarnating));
    }

    /// Waits for an image of the current incarnation at every receiver, sends
    /// `count` messages, and reads each of them, once and in order, at every
    /// one. Each has the record `Submitted`.
    fn deliver(&mut self, receivers: &mut [Receiver], lane: &mut Lane0, count: u32) {
        let mut readers = Vec::new();
        for at in 0..receivers.len() {
            let old = receivers[at].image;
            let mut image = None;
            {
                let mut all: Vec<&mut EmbeddedDriver> = std::iter::once(&mut self.a)
                    .chain(receivers.iter_mut().map(|receiver| &mut receiver.driver))
                    .collect();
                pump(&mut all, |drivers| {
                    image = drivers[at + 1]
                        .network_image(10, 3)
                        .filter(|image| Some(image.registration()) != old);
                    image.is_some()
                });
            }
            let image = image.unwrap();
            receivers[at].image = Some(image.registration());
            readers.push(
                receivers[at]
                    .driver
                    .subscribe_aggregate(&image, Role::Required)
                    .unwrap(),
            );
        }
        let (mut sent, mut submitted) = (0u32, 0u32);
        let mut seen = vec![0u32; readers.len()];
        run(&mut self.a, receivers, |_| {
            while sent < count {
                match lane.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            for (reader, seen) in readers.iter_mut().zip(seen.iter_mut()) {
                let _ = reader.poll(
                    |bytes, _, _| {
                        assert_eq!(bytes, seen.to_le_bytes(), "in order, exactly once");
                        *seen += 1;
                    },
                    BUDGET,
                );
            }
            let _ = lane
                .poll_outcomes(64, |_, record| {
                    assert_eq!(record.kind, Kind::Submitted, "{record:?}");
                    submitted += 1;
                })
                .unwrap();
            submitted == count && seen.iter().all(|seen| *seen == count)
        });
    }
}

/// A destination that never joins: whatever comes to it is there to be read.
fn quiet() -> (UdpSocket, SocketAddr) {
    let socket = silent();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// Reads what came to `socket` and returns how many datagrams there were.
fn drain(socket: &UdpSocket) -> usize {
    std::iter::repeat_with(|| socket.recv_from(&mut [0; 2048]))
        .take_while(Result::is_ok)
        .count()
}

/// Runs for `time` more.
fn wait(fan: &mut Fan, receivers: &mut [Receiver], time: Duration) {
    let start = Instant::now();
    run(&mut fan.a, receivers, |_| start.elapsed() >= time);
}

/// The one sender that `ack` is about, and the addresses of its rows.
fn rows(ack: &CloseAck) -> (GuardSenderId, Vec<(SocketAddr, bool)>) {
    let [sender] = &ack.destinations[..] else {
        panic!("{ack:?}");
    };
    assert_eq!(ack.senders.len(), 1);
    assert_eq!(ack.senders[0].0, sender.sender);
    assert_eq!(sender.forgotten, 0);
    let mut rows: Vec<_> = sender
        .rows
        .iter()
        .map(|row| (row.address, row.served))
        .collect();
    rows.sort_unstable();
    (sender.sender, rows)
}

fn sorted<const N: usize>(mut rows: [(SocketAddr, bool); N]) -> Vec<(SocketAddr, bool)> {
    rows.sort_unstable();
    rows.to_vec()
}

/// A and B, remove B, add C, close, reopen: A and C are served and nothing goes
/// to B. The acknowledgement of the next close is of another sender, with rows
/// of its own memberships only.
#[test]
fn a_reopen_serves_what_was_served_last() {
    let mut receivers = [receiver(), receiver()];
    let [a, c] = [receivers[0].address, receivers[1].address];
    let (socket, b) = quiet();
    let mut fan = Fan::new(&[a, b], &[a]);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers[..1], &mut lane, 8);
    assert!(drain(&socket) > 0, "it was announced to");

    assert_eq!(
        fan.change(&mut receivers, b, false),
        DestinationChange::Removed
    );
    assert_eq!(
        fan.change(&mut receivers, c, true),
        DestinationChange::Added
    );
    run(&mut fan.a, &mut receivers, |fan| {
        shared(fan).sender.destination_counters(0).len() == 2
    });
    receivers[0].image = None;
    fan.deliver(&mut receivers, &mut lane, 8);
    drop(lane);
    let (epoch, ack) = fan.close(&mut receivers);
    let (old, served) = rows(&ack);
    assert_eq!(served, sorted([(a, true), (c, true)]));
    let _ = drain(&socket);

    let mut lane = fan.reopen(&mut receivers, epoch);
    assert_eq!(fan.served(), [a, c]);
    fan.deliver(&mut receivers, &mut lane, 8);
    wait(&mut fan, &mut receivers, Duration::from_millis(100));
    assert_eq!(drain(&socket), 0, "nothing for the removed one");
    // A is as fixed as it was.
    assert_eq!(
        fan.change(&mut receivers, a, false),
        DestinationChange::Required
    );

    drop(lane);
    let (_, ack) = fan.close(&mut receivers);
    let (new, served) = rows(&ack);
    assert_ne!(new, old);
    assert_eq!(served, sorted([(a, true), (c, true)]));
}

/// An empty table is a publication to nobody: nothing goes to the address that
/// the channel named first. An addition is then served.
#[test]
fn a_reopen_without_destinations_waits_for_one() {
    let mut receivers = [receiver()];
    let (socket, first) = quiet();
    let mut fan = Fan::new(&[first], &[]);
    assert_eq!(
        fan.change(&mut receivers, first, false),
        DestinationChange::Removed
    );
    let (epoch, _) = fan.close(&mut receivers);
    let _ = drain(&socket);

    let mut lane = fan.reopen(&mut receivers, epoch);
    assert_eq!(fan.served(), []);
    wait(&mut fan, &mut receivers, Duration::from_millis(300));
    assert_eq!(drain(&socket), 0, "nothing to the first address");
    let second = receivers[0].address;
    assert_eq!(
        fan.change(&mut receivers, second, true),
        DestinationChange::Added
    );
    fan.deliver(&mut receivers, &mut lane, 8);
    assert_eq!(drain(&socket), 0);
}

/// Remove B, close, reopen, add B: `Quarantined` until the deadline that it had
/// from its removal, then `Added`, and it joins. An add of the next incarnation
/// that is refused in between is tried again with the same destinations.
#[test]
fn a_quarantine_keeps_its_deadline_over_a_reopen() {
    let quarantine = Duration::from_secs(3);
    let mut receivers = [receiver(), receiver()];
    let [a, b] = [receivers[0].address, receivers[1].address];
    let driver = quick(u64::try_from(quarantine.as_nanos()).unwrap());
    let mut fan = Fan::on(driver, 1, &[a, b], &[], None);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers, &mut lane, 8);
    let removed = Instant::now();
    assert_eq!(
        fan.change(&mut receivers, b, false),
        DestinationChange::Removed
    );
    drop(lane);
    let (epoch, _) = fan.close(&mut receivers);

    fan.leave(&mut receivers, epoch);
    let capacity = std::mem::take(&mut fan.a.net.as_mut().unwrap().capacity);
    let handle = fan.lane();
    for _ in 0..2 {
        run(&mut fan.a, &mut receivers, |a| {
            match a.publication(handle) {
                Err(DriverError::QuarantinedAlias { .. }) => false,
                Err(DriverError::NetworkPublicationsFull) => true,
                other => panic!("{other:?}"),
            }
        });
    }
    fan.a.net.as_mut().unwrap().capacity = capacity;
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.served(), [a]);
    let bound_to_another = |receiver: &mut Receiver| {
        let sessions = shared(&mut receiver.driver).receiver.ignored_controls();
        let mut seen = sessions.seen();
        seen.find(|(reason, _)| *reason == Ignored::BoundOtherIdentity)
            .map_or(0, |(_, count)| count)
    };
    let before = bound_to_another(&mut receivers[1]);

    let mut refused = 0;
    loop {
        match fan.change(&mut receivers, b, true) {
            DestinationChange::Quarantined => refused += 1,
            DestinationChange::Added => break,
            other => panic!("{other:?}"),
        }
        wait(&mut fan, &mut receivers, Duration::from_millis(50));
    }
    assert!(refused > 0, "added at once");
    assert!(removed.elapsed() >= quarantine);
    fan.deliver(&mut receivers, &mut lane, 8);
    // By then its receiver had forgotten the incarnation before.
    assert_eq!(bound_to_another(&mut receivers[1]), before);
}

/// A change that is asked for just before the close is in the next incarnation.
/// One that comes while there is none is refused and changes nothing.
#[test]
fn a_change_beside_a_reopen_is_whole_or_refused() {
    let mut receivers = [receiver(), receiver()];
    let [a, c] = [receivers[0].address, receivers[1].address];
    let (_socket, b) = quiet();
    let mut fan = Fan::new(&[a, b], &[]);
    let publication = fan.publication;
    fan.a.remove_network_destination(&publication, b).unwrap();
    fan.a.add_network_destination(&publication, c).unwrap();
    let (epoch, _) = fan.close(&mut receivers);
    fan.leave(&mut receivers, epoch);
    let refused = Err(DriverError::InvalidConfig);
    assert_eq!(fan.a.add_network_destination(&publication, b), refused);
    assert_eq!(fan.a.remove_network_destination(&publication, a), refused);
    run(&mut fan.a, &mut receivers, |a| {
        a.net
            .as_ref()
            .unwrap()
            .key_of(publication.registration())
            .is_none()
    });
    assert_eq!(fan.a.add_network_destination(&publication, b), refused);
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.served(), [a, c]);
    fan.deliver(&mut receivers, &mut lane, 8);
}

/// Two reopens with a change between them, over two lanes: each takes what the
/// one before served.
#[test]
fn each_reopen_takes_the_table_of_the_one_before() {
    let mut receivers = [receiver(), receiver()];
    let [a, b] = [receivers[0].address, receivers[1].address];
    let (_socket, c) = quiet();
    let mut fan = Fan::on(quick(LIVENESS), 2, &[a, c], &[a], None);
    let (epoch, _) = fan.close(&mut receivers);
    drop(fan.reopen(&mut receivers, epoch));
    assert_eq!(fan.served(), [a, c]);
    assert_eq!(
        fan.change(&mut receivers, c, false),
        DestinationChange::Removed
    );
    assert_eq!(
        fan.change(&mut receivers, b, true),
        DestinationChange::Added
    );
    let (epoch, _) = fan.close(&mut receivers);
    let mut lane = fan.reopen(&mut receivers, epoch);
    assert_eq!(fan.served(), [a, b]);
    fan.deliver(&mut receivers, &mut lane, 8);
    drop(lane);
    for stream in fan.publication.streams() {
        assert_eq!(fan.a.trace_identity(stream).unwrap().incarnation, 3);
    }
}

/// The endpoint is reset while the old sender leaves, once with its port taken so
/// that it moves, and the guard closes again before the next incarnation: the
/// destinations stay.
#[test]
fn a_reset_and_another_close_in_a_reopen_keep_the_destinations() {
    for moves in [false, true] {
        let mut receivers = [receiver(), receiver()];
        let [a, c] = [receivers[0].address, receivers[1].address];
        let (socket, b) = quiet();
        let mut fan = Fan::new(&[a, b], &[a]);
        let mut lane = fan.a.publication(fan.lane()).unwrap();
        fan.deliver(&mut receivers[..1], &mut lane, 8);
        drop(lane);
        assert_eq!(
            fan.change(&mut receivers, b, false),
            DestinationChange::Removed
        );
        assert_eq!(
            fan.change(&mut receivers, c, true),
            DestinationChange::Added
        );
        if moves {
            fan.a.net.as_mut().unwrap().occupy_ports_on_reset();
        }
        let resets = fan.a.net.as_ref().unwrap().reopened();
        let publication = fan.publication;
        force_reset(&fan.a, &publication);
        let (epoch, _) = fan.close(&mut receivers);
        run(&mut fan.a, &mut receivers, |a| {
            a.net.as_ref().unwrap().reopened() > resets
        });
        // An endpoint is reset at most once in its first interval.
        wait(&mut fan, &mut receivers, Duration::from_millis(1_100));
        fan.leave(&mut receivers, epoch);
        let net = fan.a.net.as_ref().unwrap();
        let resets = net.reopened();
        assert!(net.post_reset_request(publication.registration()));
        let handle = fan.lane();
        // Closed again before there is a next incarnation.
        let (guard, open) = (fan.guard, fan.a.guard_state(fan.guard).unwrap().epoch);
        let Closed::Now { epoch } = fan.a.close_guard(guard, open).unwrap() else {
            panic!("not closed");
        };
        run(&mut fan.a, &mut receivers, |a| {
            a.net.as_ref().unwrap().reopened() > resets
        });
        assert_eq!(fan.a.net.as_ref().unwrap().ports_moved() > 0, moves);
        wait(&mut fan, &mut receivers, Duration::from_millis(100));
        assert!(matches!(
            fan.a.publication(handle),
            Err(DriverError::GuardNotOpen { .. })
        ));
        let _ = drain(&socket);
        let mut lane = fan.reopen(&mut receivers, epoch);
        assert_eq!(fan.served(), [a, c], "moves {moves}");
        fan.deliver(&mut receivers, &mut lane, 8);
        assert_eq!(drain(&socket), 0, "moves {moves}");
    }
}

/// The sender of the old incarnation ends without its destinations: it gave
/// nothing back, or it had refused the publication when its removal was asked
/// for. No call reopens it, no lane is swapped, and it can be removed.
#[test]
fn a_reopen_without_the_table_fails_until_the_removal() {
    for refused in [false, true] {
        let mut receivers = [receiver()];
        let (socket, b) = quiet();
        let mut fan = Fan::new(&[receivers[0].address, b], &[]);
        let (epoch, _) = fan.close(&mut receivers);
        fan.leave(&mut receivers, epoch);
        let registration = fan.publication.registration();
        let net = fan.a.net.as_ref().unwrap();
        assert!(net.post_ended_without_table(registration, refused));
        run(&mut fan.a, &mut receivers, |a| {
            a.net.as_ref().unwrap().key_of(registration).is_none()
        });
        wait(&mut fan, &mut receivers, Duration::from_millis(100));
        let _ = drain(&socket);
        let lane = fan.lane();
        let lost = DriverError::DestinationsLost {
            stream: registration,
        };
        for _ in 0..3 {
            assert_eq!(
                fan.a.publication(lane).err(),
                Some(lost),
                "refused {refused}"
            );
            wait(&mut fan, &mut receivers, Duration::from_millis(20));
        }
        assert_eq!(fan.a.trace_identity(lane).unwrap().incarnation, 1);
        assert_eq!(fan.state(), Some(NetworkPublicationState::Reincarnating));
        assert_eq!(drain(&socket), 0);

        let publication = fan.publication;
        fan.a.remove_aggregate(&publication).unwrap();
        run(&mut fan.a, &mut receivers, |a| {
            a.net.as_ref().unwrap().send_endpoints() == 0
        });
        assert_eq!(fan.state(), None);
    }
}

/// An abort of the old incarnation that ends while it is being removed for a
/// reopen changes nothing: the removal gives the table back.
#[test]
fn an_abort_that_ends_in_a_reopen_keeps_the_table() {
    let mut receivers = [receiver()];
    let (_socket, b) = quiet();
    let a = receivers[0].address;
    let mut fan = Fan::new(&[a, b], &[]);
    assert_eq!(
        fan.change(&mut receivers, b, false),
        DestinationChange::Removed
    );
    let (epoch, _) = fan.close(&mut receivers);
    fan.leave(&mut receivers, epoch);
    let registration = fan.publication.registration();
    let net = fan.a.net.as_ref().unwrap();
    assert!(net.post_abort_ended(registration, 1));
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.served(), [a]);
    fan.deliver(&mut receivers, &mut lane, 8);
}

/// The bucket of the next incarnation starts empty: a list earns no new burst by
/// a reopen.
#[test]
fn a_reopen_of_a_list_gives_no_new_burst() {
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    const BURST: u64 = 4;
    let mut receivers = [receiver()];
    let rate = GuardRate::publication(RatePolicy {
        messages: Rate {
            per_second: 1,
            burst: BURST,
        },
        bytes: None,
    });
    let a = receivers[0].address;
    let mut fan = Fan::on(quick(LIVENESS), 1, &[a], &[], Some(rate));
    let full = |a: &EmbeddedDriver| {
        let tokens = a.net.as_ref().unwrap().gate_message_tokens();
        assert_eq!(tokens.len(), 1);
        tokens[0] == Some(BURST)
    };
    assert!(full(&fan.a), "the first one starts full");
    let (epoch, _) = fan.close(&mut receivers);
    let lane = fan.reopen(&mut receivers, epoch);
    // At one a second a loaded run earns one or so meanwhile, never the burst.
    assert!(!full(&fan.a));
    assert!(lane.guard().unwrap().rate_tokens() < Some(BURST));
}

/// A destination that the sender removed by itself stays out, as one removed by a
/// command: here one whose receiver stopped.
#[test]
fn a_slow_destination_stays_out_after_a_reopen() {
    let mut receivers = vec![receiver(), receiver()];
    let [a, b] = [receivers[0].address, receivers[1].address];
    let mut fan = Fan::fastest(&[a, b]);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers, &mut lane, 4);
    // It answers nothing any more.
    let _stopped = receivers.pop();
    let removed = fan.removal(&mut receivers, &mut lane);
    assert_eq!(removed, (b, RemovalReason::Slow));
    fan.stays_out(&mut receivers, lane);
}

/// The same under a managed guard, which closes and opens by its own commands;
/// also with its endpoint reset in between, at its port and at another one.
#[cfg(target_os = "linux")]
#[test]
fn a_managed_guard_reopens_a_list() {
    for (resets, moves) in [(false, false), (true, false), (true, true)] {
        managed_reopen(resets, moves);
    }
}

#[cfg(target_os = "linux")]
fn managed_reopen(resets: bool, moves: bool) {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};

    let mut receivers = [receiver(), receiver()];
    let [a, c] = [receivers[0].address, receivers[1].address];
    let (_socket, b) = quiet();
    let mut driver = quick(LIVENESS);
    // A loaded host can take longer than the default for a send, which closes
    // the guard.
    driver.config.managed_handoff_bound = 60_000 * MS;
    let guard = driver.add_managed_guard("managed").unwrap();
    let mut sequence = 0;
    let mut managed = |driver: &mut EmbeddedDriver, command: Option<ManagedCommand>| {
        sequence += 1;
        let id = ManagedId {
            session: 1,
            sequence,
        };
        let request = command.map_or(ManagedRequest::Read, ManagedRequest::Command);
        let (outcome, view) = driver.managed_guard(guard, id, request).unwrap();
        assert!(command.is_none() || outcome == ManagedOutcome::Applied);
        view
    };
    let view = managed(&mut driver, None);
    let token = 1 << 63;
    let _ = managed(
        &mut driver,
        Some(ManagedCommand::RecoveryCutoff {
            generation: view.generation,
            token,
            until: karyos_sys::host_clock::host_monotonic_ns() + 3_600_000 * MS,
            grant: 1,
        }),
    );
    let _ = managed(
        &mut driver,
        Some(ManagedCommand::RecoveryReopen {
            word: view.word,
            generation: view.generation,
            token,
        }),
    );
    let mut fan = Fan::under(driver, guard, 1, (&[a, b], &[a]), None);
    assert_eq!(
        fan.change(&mut receivers, b, false),
        DestinationChange::Removed
    );
    assert_eq!(
        fan.change(&mut receivers, c, true),
        DestinationChange::Added
    );
    if moves {
        fan.a.net.as_mut().unwrap().occupy_ports_on_reset();
    }
    let before = fan.a.net.as_ref().unwrap().reopened();
    if resets {
        force_reset(&fan.a, &fan.publication);
    }
    let open = managed(&mut fan.a, None).word;
    let _ = managed(&mut fan.a, Some(ManagedCommand::Close { word: open }));
    let view = managed(&mut fan.a, None);
    let word = view.word;
    assert_eq!(word, open + 1);
    let _ = fan.closed(&mut receivers, word);
    run(&mut fan.a, &mut receivers, |a| {
        !resets || a.net.as_ref().unwrap().reopened() > before
    });
    assert_eq!(fan.a.net.as_ref().unwrap().ports_moved() > 0, moves);
    let _ = managed(
        &mut fan.a,
        Some(ManagedCommand::Reopen {
            word,
            generation: view.generation,
        }),
    );
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.served(), [a, c]);
    fan.deliver(&mut receivers, &mut lane, 8);
}
