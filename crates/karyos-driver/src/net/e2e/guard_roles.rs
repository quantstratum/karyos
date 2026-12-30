// SPDX-License-Identifier: Apache-2.0

//! A network publication that has a guard and whose receivers have roles
//! (karyos#1702): the roles change nothing in what the guard promises, and the
//! guard nothing in what the roles do.

use super::*;
use crate::guard_streams::REASON_GUARD_CLOSED;
use crate::guards::GuardHandle;
use crate::membership::{PublicationRoles, ReceiverIdentity, Strategy};
use crate::net::NetworkGuard;
use crate::sessions::receive::SessionConfig;
use karyos_protocol::channel::FlowControl;
use karyos_protocol::cnc::NetworkAdmission;
use karyos_protocol::network::{Control, Datagram, classify};
use karyos_sys::guard::Closed;
use karyos_sys::outcome_ring::Kind;

/// The receiver that every publication here requires.
const REQUIRED: u64 = 77;
/// The outcome records of a lane (`C_m`).
const MESSAGES: u64 = 4;

type Lane0 = karyos_client::ClientPublication<HeapTerms>;

fn roles(strategy: Strategy) -> PublicationRoles {
    PublicationRoles {
        strategy,
        required: vec![REQUIRED],
        tags: vec![(REQUIRED, 9)],
    }
}

fn required() -> ReceiverIdentity {
    ReceiverIdentity {
        receiver_id: core::num::NonZeroU64::new(REQUIRED).unwrap(),
        group_tag: 9,
    }
}

/// One lane, with a spare slot more for the walker of the guard.
fn config() -> AggregateConfig {
    let mut config = aggregate(10, 3, 1);
    config.stream.buffer.spare_slots = 4;
    config
}

fn open_guard(driver: &mut EmbeddedDriver) -> GuardHandle {
    let guard = driver.add_guard("roles").unwrap();
    assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
    guard
}

const fn guarded(guard: GuardHandle) -> NetworkGuard {
    NetworkGuard {
        guard,
        messages: MESSAGES,
        rate: None,
    }
}

fn add(
    driver: &mut EmbeddedDriver,
    guard: GuardHandle,
    there: &UdpConfig,
    strategy: Strategy,
) -> AggregateHandle {
    driver
        .add_guarded_network_publication_with_roles(
            config(),
            there,
            guarded(guard),
            roles(strategy),
        )
        .unwrap()
}

fn lane_of(driver: &mut EmbeddedDriver, publication: &AggregateHandle) -> Lane0 {
    driver
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap()
}

/// Commits `count` messages, each accepted.
fn commit(lane: &mut Lane0, count: usize) {
    for _ in 0..count {
        let offered = lane.offer(&[7u8; 1000]).unwrap();
        assert!(
            matches!(offered, OfferOutcome::Accepted { .. }),
            "{offered:?}"
        );
    }
}

fn poll(lane: &mut Lane0, into: &mut Vec<(Kind, u64)>) {
    let _ = lane
        .poll_outcomes(64, |_, record| {
            into.push((record.kind, record.reason));
        })
        .unwrap();
}

/// DATA that the sender handed to its backend.
fn submitted(driver: &mut EmbeddedDriver) -> u64 {
    shared(driver)
        .sender
        .outbound_counters(0)
        .unwrap()
        .submitted
}

fn close(driver: &mut EmbeddedDriver, guard: GuardHandle) -> u64 {
    close_at(driver, guard, 2)
}

/// Closes `guard`, open at `open`.
fn close_at(driver: &mut EmbeddedDriver, guard: GuardHandle, open: u64) -> u64 {
    let Closed::Now { epoch } = driver.close_guard(guard, open).unwrap() else {
        panic!("not closed");
    };
    epoch
}

/// Works until the close is effective and the lane has ended; returns the
/// records read on the way.
fn ended(
    drivers: &mut [&mut EmbeddedDriver],
    lane: &mut Lane0,
    (guard, epoch): (GuardHandle, u64),
) -> Vec<(Kind, u64)> {
    // The publisher sees the close at its next offer.
    assert_eq!(lane.offer(b"late").unwrap(), OfferOutcome::Gated);
    ended_after_offer(drivers, lane, (guard, epoch))
}

/// As [`ended`], of a lane whose publisher has seen the close.
fn ended_after_offer(
    drivers: &mut [&mut EmbeddedDriver],
    lane: &mut Lane0,
    (guard, epoch): (GuardHandle, u64),
) -> Vec<(Kind, u64)> {
    let mut records = Vec::new();
    pump(drivers, |drivers| {
        poll(lane, &mut records);
        let ack = drivers[0].close_guard_ack(guard, epoch).unwrap();
        ack.effective() == Some(true)
            && records.last().is_some_and(|(kind, _)| *kind == Kind::Ended)
    });
    records
}

/// `count` messages aborted by the close, then the end of the lane.
fn aborted(count: usize) -> Vec<(Kind, u64)> {
    let reason = REASON_GUARD_CLOSED;
    let mut records = vec![(Kind::Aborted, reason); count];
    records.push((Kind::Ended, reason));
    records
}

/// A publisher and a receiver whose images and aliases go fast.
fn pair() -> (EmbeddedDriver, EmbeddedDriver) {
    let one = || {
        driver_with(
            ThreadingMode::Shared,
            AgentConfig {
                sessions: SessionConfig {
                    alias_quarantine: 20 * MS,
                    ..SessionConfig::default()
                },
                // Only silence retires an image here.
                idle_image_timeout: 60_000 * MS,
                ..fast_agents()
            },
        )
    };
    (one(), one())
}

/// While the required receiver is missing no first DATA leaves, and the SETUP
/// does, again and again. A close ends what waited, and then nothing leaves.
#[test]
fn a_missing_required_receiver_holds_data_and_not_setup() {
    let mut a = driver(ThreadingMode::Shared);
    let nobody = silent();
    nobody.set_nonblocking(true).unwrap();
    let there = channel(nobody.local_addr().unwrap(), true);
    let guard = open_guard(&mut a);
    let publication = add(&mut a, guard, &there, Strategy::Min);
    let mut lane = lane_of(&mut a, &publication);
    commit(&mut lane, 3);

    let mut buffer = [0u8; 2048];
    let mut setups = 0;
    pump(&mut [&mut a], |drivers| {
        while let Ok(length) = nobody.recv(&mut buffer) {
            match classify(&buffer[..length]).unwrap() {
                Datagram::Control(Control::SetupAnnounce(_)) => setups += 1,
                other => panic!("sent without its required receiver: {other:?}"),
            }
        }
        setups >= 3
            && drivers[0].network_publication_admission(&publication)
                == Some(NetworkAdmission::NotJoined)
    });
    let mut records = Vec::new();
    poll(&mut lane, &mut records);
    assert_eq!(records, []);

    let epoch = close(&mut a, guard);
    let records = ended(&mut [&mut a], &mut lane, (guard, epoch));
    assert_eq!(records, aborted(3));
    assert_eq!(submitted(&mut a), 0);

    // An announcement went every 100 ms or so; none does any more.
    while nobody.recv(&mut buffer).is_ok() {}
    let begin = std::time::Instant::now();
    while begin.elapsed() < Duration::from_millis(500) {
        let _ = a.do_work().unwrap();
        assert!(nobody.recv(&mut buffer).is_err(), "sent after the close");
    }
}

/// The same with a receiver that has joined and is not the required one: it
/// makes no difference to the guard.
#[test]
fn an_optional_receiver_does_not_replace_the_required_one() {
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let _ = b
        .add_network_subscription(10, &channel(ANY_PORT, true))
        .unwrap();
    let there = channel(bound(&b, 10), true);
    let guard = open_guard(&mut a);
    let publication = add(&mut a, guard, &there, Strategy::Min);
    let mut lane = lane_of(&mut a, &publication);
    commit(&mut lane, 2);
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[1].network_image(10, 3).is_some()
    });
    for _ in 0..200 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    assert_eq!(
        a.network_publication_admission(&publication),
        Some(NetworkAdmission::NotJoined)
    );
    let epoch = close(&mut a, guard);
    let records = ended(&mut [&mut a, &mut b], &mut lane, (guard, epoch));
    assert_eq!(records, aborted(2));
    assert_eq!(submitted(&mut a), 0);
    let received = b.net.as_ref().unwrap().receiver_counters().unwrap();
    assert_eq!(received.data_committed, 0);
}

/// Under every strategy: the required receiver gets the messages, each one is
/// `Submitted`, and it bounds the sender at its window. A close then ends what
/// waits for that window, and room in the window sends nothing any more.
#[test]
fn a_close_ends_what_waits_for_the_window_of_the_required_receiver() {
    for (fc, strategy) in [
        (None, Strategy::Min),
        (Some(FlowControl::Max), Strategy::Max),
        (Some(FlowControl::Tagged(9)), Strategy::Tagged(9)),
    ] {
        let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
        let _ = b
            .add_network_subscription_as(10, &channel(ANY_PORT, true), required())
            .unwrap();
        let mut there = channel(bound(&b, 10), true);
        there.flow_control = fc;
        let guard = open_guard(&mut a);
        let publication = add(&mut a, guard, &there, strategy);
        let mut lane = lane_of(&mut a, &publication);
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(10, 3);
            image.is_some()
                && drivers[0].network_publication_admission(&publication)
                    == Some(NetworkAdmission::Open)
        });
        // It reads nothing yet.
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let (mut accepted, mut records, mut still) = (0usize, Vec::new(), 0);
        pump(&mut [&mut a, &mut b], |_| {
            let before = (accepted, records.len());
            if matches!(
                lane.offer(&[7u8; 1000]).unwrap(),
                OfferOutcome::Accepted { .. }
            ) {
                accepted += 1;
            }
            poll(&mut lane, &mut records);
            still = if before == (accepted, records.len()) {
                still + 1
            } else {
                0
            };
            still == 200
        });
        assert!(
            records.iter().all(|(kind, _)| *kind == Kind::Submitted),
            "{strategy:?} {records:?}"
        );
        let sent = records.len();
        let waiting = accepted - sent;
        assert!(sent > 0 && waiting > 0, "{strategy:?} {sent} {waiting}");

        let epoch = close(&mut a, guard);
        let records = ended(&mut [&mut a, &mut b], &mut lane, (guard, epoch));
        assert_eq!(records, aborted(waiting), "{strategy:?}");
        let quiet = submitted(&mut a);
        let mut seen = 0;
        let mut rounds = 0;
        pump(&mut [&mut a, &mut b], |_| {
            let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
            rounds += 1;
            seen == sent && rounds > 200
        });
        assert_eq!(submitted(&mut a), quiet, "{strategy:?}");
    }
}

/// The incarnation after a reopen has the same roles: it waits for the required
/// receiver, and goes on when it is there. Its close ends what waits again.
#[test]
fn a_reopened_publication_requires_the_same_receiver() {
    let (mut a, mut b) = pair();
    let subscription = b
        .add_network_subscription_as(10, &channel(ANY_PORT, true), required())
        .unwrap();
    let here = channel(bound(&b, 10), true);
    let guard = open_guard(&mut a);
    let publication = add(&mut a, guard, &here, Strategy::Min);
    let first = lane_of(&mut a, &publication);
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].network_publication_admission(&publication) == Some(NetworkAdmission::Open)
    });

    // The receiver goes, and the guard closes and opens again.
    assert!(b.remove_network_subscription(subscription).unwrap());
    let epoch = close(&mut a, guard);
    drop(first);
    let stream = publication.lane(Lane::ZERO).unwrap();
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].seal_reason(stream) == Ok(Some(SealReason::GuardClosed))
    });
    let open = a.reopen_guard(guard, epoch, epoch).unwrap();
    let mut second = None;
    pump(&mut [&mut a, &mut b], |drivers| {
        match drivers[0].publication(stream) {
            Err(DriverError::GuardSealed { .. } | DriverError::QuarantinedAlias { .. }) => false,
            other => {
                second = Some(other.unwrap());
                true
            }
        }
    });
    let mut second = second.unwrap();
    assert_eq!(a.trace_identity(stream).unwrap().incarnation, 2);
    commit(&mut second, 2);
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].network_publication_admission(&publication) == Some(NetworkAdmission::NotJoined)
    });
    for _ in 0..200 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    let mut records = Vec::new();
    poll(&mut second, &mut records);
    assert_eq!(records, [], "sent without its required receiver");

    // It is back at the same address.
    let mut back = None;
    pump(&mut [&mut a, &mut b], |drivers| {
        if back.is_none() {
            back = drivers[1]
                .add_network_subscription_as(10, &here, required())
                .ok();
        }
        poll(&mut second, &mut records);
        records.len() == 2
    });
    assert!(records.iter().all(|(kind, _)| *kind == Kind::Submitted));
    assert_eq!(
        a.network_publication_admission(&publication),
        Some(NetworkAdmission::Open)
    );

    // It goes again, and this incarnation closes with messages that wait.
    assert!(b.remove_network_subscription(back.unwrap()).unwrap());
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].network_publication_admission(&publication)
            == Some(NetworkAdmission::LostRequired)
    });
    commit(&mut second, 2);
    for _ in 0..200 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
    }
    let epoch = close_at(&mut a, guard, open);
    let records = ended(&mut [&mut a, &mut b], &mut second, (guard, epoch));
    assert_eq!(records, aborted(2));
}

/// With a `schedule_capacity` the lanes are timed, with the default settings:
/// more messages than the ring holds go to the required receiver, and a close
/// ends one whose time has not come.
#[test]
fn a_timed_lane_takes_the_guard_and_the_roles() {
    const AHEAD: u64 = 100 * MS;

    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let _ = b
        .add_network_subscription_as(10, &channel(ANY_PORT, true), required())
        .unwrap();
    let there = channel(bound(&b, 10), true);
    let guard = open_guard(&mut a);
    let mut timed = config();
    timed.stream.buffer.schedule_capacity = 4;
    let publication = a
        .add_guarded_network_publication_with_roles(
            timed,
            &there,
            guarded(guard),
            roles(Strategy::Min),
        )
        .unwrap();
    let mut lane = lane_of(&mut a, &publication);
    let mut image = None;
    pump(&mut [&mut a, &mut b], |drivers| {
        image = drivers[1].network_image(10, 3);
        image.is_some()
    });
    let mut reader = b
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let now = karyos_sys::host_clock::host_monotonic_ns;
    let (mut sent, mut seen, mut records) = (0, 0, Vec::new());
    pump(&mut [&mut a, &mut b], |_| {
        while sent < 16
            && matches!(
                lane.offer_at(b"due", now()).unwrap(),
                OfferOutcome::Accepted { .. }
            )
        {
            sent += 1;
        }
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        poll(&mut lane, &mut records);
        seen == 16 && records.len() == 16
    });
    assert!(records.iter().all(|(kind, _)| *kind == Kind::Submitted));

    let before = submitted(&mut a);
    // Back pressure until the sender has freed the ring.
    pump(&mut [&mut a, &mut b], |_| {
        matches!(
            lane.offer_at(b"early", now() + AHEAD).unwrap(),
            OfferOutcome::Accepted { .. }
        )
    });
    let epoch = close(&mut a, guard);
    assert_eq!(lane.offer_at(b"late", now()).unwrap(), OfferOutcome::Gated);
    let records = ended_after_offer(&mut [&mut a, &mut b], &mut lane, (guard, epoch));
    assert_eq!(records, aborted(1));
    let begin = std::time::Instant::now();
    pump(&mut [&mut a, &mut b], |_| {
        begin.elapsed() > Duration::from_nanos(2 * AHEAD)
    });
    assert_eq!(submitted(&mut a), before);
}

/// What is refused leaves nothing: no aggregate, no sender at the guard.
#[test]
fn a_refused_add_leaves_nothing() {
    use karyos_protocol::channel::ControlMode;

    let mut a = driver(ThreadingMode::Shared);
    let nobody = silent();
    let address = nobody.local_addr().unwrap();
    let there = channel(address, true);
    let several = |destinations: Vec<SocketAddr>, control, mode| UdpConfig {
        destination: Destination::MultiDestination {
            destinations,
            control,
            mode,
        },
        ..channel(address, true)
    };
    let guard = open_guard(&mut a);
    let twice = PublicationRoles {
        required: vec![REQUIRED, REQUIRED],
        ..roles(Strategy::Min)
    };
    // Refused for its roles before any key is looked for.
    let uri = format!(
        "karyos:udp?endpoint={address}|security=authenticated|channel-key=3|channel-id=7|\
         publisher-id=5|pairwise-key=9|receiver-id=77"
    );
    let karyos_protocol::channel::Media::Udp(protected) =
        karyos_protocol::channel::ChannelConfig::parse(&uri)
            .unwrap()
            .media
    else {
        panic!("not udp");
    };
    for (channel, roles, error) in [
        (
            protected,
            roles(Strategy::Min),
            DriverError::AuthenticatedRefused {
                reason: crate::error::AuthRefusal::Unsupported {
                    operation: crate::error::AuthUnsupported::Roles,
                },
            },
        ),
        (
            several(vec![address], None, ControlMode::Manual),
            roles(Strategy::Min),
            DriverError::UnsupportedChannel,
        ),
        (
            several(Vec::new(), Some(address), ControlMode::Dynamic),
            roles(Strategy::Min),
            DriverError::DynamicRegistrationUnsupported,
        ),
        (
            there.clone(),
            roles(Strategy::Max),
            DriverError::StrategyConflict,
        ),
        (there.clone(), twice, DriverError::InvalidRoles),
    ] {
        assert_eq!(
            a.add_guarded_network_publication_with_roles(config(), &channel, guarded(guard), roles),
            Err(error)
        );
    }
    // The key is free, and this one is the only sender of the guard.
    let _ = add(&mut a, guard, &there, Strategy::Min);
    let epoch = close(&mut a, guard);
    assert_eq!(a.close_guard_ack(guard, epoch).unwrap().senders.len(), 1);
}

/// A client of the command ring in this process is refused the publication, as
/// any other guarded one: it is granted no binding.
#[test]
fn a_client_of_the_command_ring_is_refused_the_guarded_publication() {
    use karyos_client::Outcome;
    use karyos_protocol::cnc::{ErrorCode, StreamKey};

    let mut a = driver(ThreadingMode::Shared);
    let nobody = silent();
    let there = channel(nobody.local_addr().unwrap(), true);
    let guard = open_guard(&mut a);
    let _ = add(&mut a, guard, &there, Strategy::Min);
    let mut client = a.connect().unwrap();
    let key = StreamKey {
        stream_id: 10,
        session_id: 3,
    };
    let _ = client.add_publication(key, true).unwrap();
    let mut refused = None;
    pump(&mut [&mut a], |_| {
        let _ = client.poll(usize::MAX, |completion| match completion.outcome {
            Outcome::Refused { code, .. } => refused = Some(code),
            other => panic!("{other:?}"),
        });
        refused.is_some()
    });
    assert_eq!(refused, Some(ErrorCode::InvalidPublicationMode));
}

/// The recovery of a managed guard: a lease of an hour, and its word open. `round`
/// tells its commands and its token from those of another.
#[cfg(target_os = "linux")]
fn recover(driver: &mut EmbeddedDriver, guard: crate::guards::GuardHandle, round: u64) {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};

    let mut run = |step, request| {
        let id = ManagedId {
            session: 1,
            sequence: 3 * round + step,
        };
        driver.managed_guard(guard, id, request).unwrap()
    };
    let (_, view) = run(0, ManagedRequest::Read);
    let token = 1 << 63 | round;
    let commands = [
        ManagedCommand::RecoveryCutoff {
            generation: view.generation,
            token,
            until: karyos_sys::host_clock::host_monotonic_ns() + 3_600_000 * MS,
            grant: 1,
        },
        ManagedCommand::RecoveryReopen {
            word: view.word,
            generation: view.generation,
            token,
        },
    ];
    for (step, command) in (1..).zip(commands) {
        let (outcome, _) = run(step, ManagedRequest::Command(command));
        assert_eq!(outcome, ManagedOutcome::Applied);
    }
}

/// karyos#1735: an ANNOUNCE that is handed over late is a breach like DATA, with an
/// hour of the lease to go. It latches both managed guards of the driver, also the
/// one that sent nothing, and counts for its own. Both recover, and an ANNOUNCE of
/// another publication in time is no breach. The first one stays silent.
#[cfg(target_os = "linux")]
#[test]
fn a_late_control_latches_every_managed_guard_of_the_driver() {
    let mut a = driver(ThreadingMode::Shared);
    let guards = ["first", "second"].map(|name| a.add_managed_guard(name).unwrap());
    for guard in guards {
        recover(&mut a, guard, 1);
    }
    let open = |a: &EmbeddedDriver| guards.map(|guard| a.guard_state(guard).unwrap().open);
    let late = |a: &EmbeddedDriver| {
        guards.map(|guard| {
            let (_, count, disabled) = a.managed_late_exposures(guard).unwrap();
            (count, disabled)
        })
    };
    assert_eq!(open(&a), [true; 2]);
    // Nobody answers, so a publication sends nothing but its ANNOUNCE.
    let nobody = silent();
    nobody.set_nonblocking(true).unwrap();
    let there = channel(nobody.local_addr().unwrap(), true);
    // The stream of each ANNOUNCE that came.
    let received = || {
        let mut bytes = [0; 2048];
        let next = || {
            let length = nobody.recv(&mut bytes).ok()?;
            match classify(&bytes[..length]) {
                Ok(Datagram::Control(Control::SetupAnnounce(announce))) => {
                    Some(announce.alias.stream_id)
                }
                other => panic!("{other:?}"),
            }
        };
        std::iter::from_fn(next).collect::<Vec<_>>()
    };
    // A busy host does not make the record of the breach late here, which would disable
    // the guards at the first one.
    a.config.guard_cutoff_slack = 600_000 * MS;
    a.config.managed_breach_window = 3_600_000 * MS;

    // No handoff is as short as a nanosecond.
    a.config.managed_handoff_bound = 1;
    let _ = add(&mut a, guards[0], &there, Strategy::Min);
    pump(&mut [&mut a], |drivers| open(drivers[0]) == [false; 2]);
    assert_eq!(late(&a), [(1, false), (0, false)]);
    for _ in 0..500 {
        let _ = a.do_work().unwrap();
    }
    assert_eq!(received(), [10], "the late one, and none after it");

    // The recovery of each guard. The first publication does not come back with it.
    a.config.managed_handoff_bound = 3_600_000 * MS;
    for guard in guards {
        recover(&mut a, guard, 2);
    }
    assert_eq!(open(&a), [true; 2]);
    let mut config = config();
    config.stream.buffer.stream_id = 11;
    let _ = a
        .add_guarded_network_publication(config, &there, guarded(guards[1]))
        .unwrap();
    let mut seen = Vec::new();
    pump(&mut [&mut a], |_| {
        seen.extend(received());
        !seen.is_empty()
    });
    for _ in 0..500 {
        let _ = a.do_work().unwrap();
    }
    seen.extend(received());
    assert!(seen.iter().all(|stream| *stream == 11), "{seen:?}");
    assert_eq!(open(&a), [true; 2]);
    assert_eq!(late(&a), [(1, false), (0, false)]);
}

/// The lease of a managed guard ends by itself: what is committed after it does
/// not leave, although the required receiver is there and has room.
#[cfg(target_os = "linux")]
#[test]
fn nothing_leaves_after_the_lease_of_a_managed_guard() {
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    // A busy host does not make a handoff late here.
    a.config.managed_handoff_bound = 3_600_000 * MS;
    let guard = a.add_managed_guard("managed").unwrap();
    recover(&mut a, guard, 1);
    let _ = b
        .add_network_subscription_as(10, &channel(ANY_PORT, true), required())
        .unwrap();
    let there = channel(bound(&b, 10), true);
    let publication = add(&mut a, guard, &there, Strategy::Min);
    let mut lane = lane_of(&mut a, &publication);
    commit(&mut lane, 2);
    let mut records = Vec::new();
    pump(&mut [&mut a, &mut b], |_| {
        poll(&mut lane, &mut records);
        records.len() == 2
    });
    assert!(records.iter().all(|(kind, _)| *kind == Kind::Submitted));

    // For the gate it is past the cutoff from here.
    let sent = submitted(&mut a);
    shared(&mut a).sender.set_guard_lease_clock(0, || u64::MAX);
    commit(&mut lane, 2);
    for _ in 0..500 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        poll(&mut lane, &mut records);
    }
    assert_eq!(submitted(&mut a), sent);
    assert!(
        records[2..]
            .iter()
            .all(|(kind, _)| *kind != Kind::Submitted),
        "{records:?}"
    );
}
