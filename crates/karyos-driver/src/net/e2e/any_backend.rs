// SPDX-License-Identifier: Apache-2.0

//! The driver over a backend that is not the default one (ADR-0145 step 5,
//! karyos#1566): the operating system's sockets behind seats and halves of its
//! own, and the halves are not `Send`.

use super::*;
use crate::agents::control::CONTROL_QUEUE_DEPTH;
use crate::agents::tests::any_backend::{Call, Device, Local, RepairFault, SlotFault};
use crate::agents::{AgentCommand, AgentEvent, AgentKind, EndpointId};
use crate::clock::SystemClock;
use crate::diagnostics::ErrorCode;
use crate::net::{DefaultBackend, EndpointPurpose, Groups, NetworkShutdown};
use karyos_io::backend::OpenError;
use karyos_io::sockets::OsSocket;
use std::sync::Arc;

mod control_recovery;
mod control_reopen;
mod counters;
mod interfaces;
mod path_sockets;
mod path_states;
mod refused_paths;

type OsLocal = Local<OsSocket>;
type LocalDriver = EmbeddedDriver<HeapTerms, OsLocal>;

const MODES: [ThreadingMode; 3] = [
    ThreadingMode::Shared,
    ThreadingMode::Dedicated,
    ThreadingMode::SharedNetwork,
];

fn config(threading: ThreadingMode) -> DriverConfig {
    DriverConfig {
        network: Some(NetworkConfig {
            threading,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    }
}

fn over(backend: OsLocal, config: DriverConfig) -> Result<LocalDriver, DriverError> {
    EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), backend)
}

/// In every mode: open, send, receive, reset, send again, close. The backend
/// and its endpoints stay on the thread of the driver, each half on that of
/// its agent.
#[test]
fn a_driver_works_over_another_backend_in_every_mode() {
    let conductor = std::thread::current().id();
    for mode in MODES {
        let (sender, receiver) = (OsLocal::os(), OsLocal::os());
        let calls = [sender.calls.clone(), receiver.calls.clone()];
        let mut a = over(sender, config(mode)).unwrap();
        let mut b = over(receiver, config(mode)).unwrap();
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..64);
        force_reset(&a, &publication);
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[0].net.as_ref().unwrap().reopened() == 1
        });
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 64..128);

        drop((lane, reader));
        for driver in [&mut a, &mut b] {
            let shutdown = driver.close_network().unwrap();
            assert!(shutdown.agents_stopped, "{mode:?}");
            assert!(shutdown.failures.is_empty() && shutdown.late.is_empty());
            assert!(shutdown.endpoints_retired >= 1, "{mode:?}");
            assert_eq!(shutdown.endpoints_dropped, 0, "{mode:?}");
        }
        drop((a, b));
        for call in [Call::Join, Call::Reset, Call::Reopen] {
            assert_eq!(calls[0].threads(call), [conductor], "{mode:?} {call:?}");
        }
        for calls in &calls {
            for call in [
                Call::Open,
                Call::Retire,
                Call::DropEndpoint,
                Call::DropBackend,
            ] {
                assert_eq!(calls.threads(call), [conductor], "{mode:?} {call:?}");
            }
            let agents = [AgentKind::Sender, AgentKind::Receiver].map(|agent| {
                let used = calls.threads(Call::Use(agent));
                assert_eq!(used.len(), 1, "{mode:?} {agent:?}");
                assert_eq!(calls.threads(Call::OpenSeat(agent)), used);
                assert_eq!(calls.threads(Call::Close(agent)), used);
                used[0]
            });
            assert_eq!(agents[0] == conductor, mode == ThreadingMode::Shared);
            assert_eq!(agents[0] != agents[1], mode == ThreadingMode::Dedicated);
        }
    }
}

/// karyos#1667: the publisher's repair queue is lost while a receiver misses
/// data. The publisher resets its endpoint by itself, once, and the stream goes
/// on: nothing else fails or needs help. The counter shows it.
#[test]
fn a_stream_goes_on_after_its_repair_queue_is_lost() {
    for fault in [
        RepairFault::Unknown,
        RepairFault::Later,
        RepairFault::LaterHeld,
    ] {
        let backend = OsLocal::os();
        let device = Arc::clone(&backend.device);
        let mut a = over(backend, config(ThreadingMode::Shared)).unwrap();
        let mut b = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..8);

        // The repair of the first loss meets the fault, that of the second
        // finds the queue lost.
        device.lock().unwrap().repair_fault = Some(fault);
        shared(&mut b).receiver.drop_data(&[1]);
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 8..64);
        shared(&mut b).receiver.drop_data(&[1]);
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 64..256);

        assert_eq!(device.lock().unwrap().faulted.len(), 1, "{fault:?}");
        assert_eq!(a.net.as_ref().unwrap().reopened(), 1, "{fault:?}");
        let lost: Vec<u64> = cells(&a, "network repair queues lost")
            .iter()
            .map(|(value, _)| *value)
            .collect();
        assert_eq!(lost, [1], "{fault:?}");
    }
}

/// karyos#1758: the publisher's backend is still at the reset of an endpoint on which a
/// datagram is of unknown exposure. The sender has no half by then, and the close of
/// the guard is not effective. It is once the reset ended, also if the endpoint then
/// fails for good and never comes back, and also if the publication is `gone` by then.
#[test]
fn a_close_waits_for_the_reset_that_the_backend_has_not_finished() {
    use karyos_sys::guard::Closed;

    for mode in MODES {
        for (reopens, gone) in [(true, false), (false, false), (true, true), (false, true)] {
            let what = format!("{mode:?} {reopens} {gone}");
            let backend = OsLocal::os();
            let device = Arc::clone(&backend.device);
            let mut a = over(backend, config(mode)).unwrap();
            let mut b = over(OsLocal::os(), config(mode)).unwrap();
            let _ = b
                .add_network_subscription(10, &channel(ANY_PORT, true))
                .unwrap();
            let there = channel(bound(&b, 10), true);
            let guard = a.add_guard("net").unwrap();
            let _ = a.reopen_guard(guard, 1, 1).unwrap();
            let mut lanes = aggregate(10, 3, 1);
            lanes.stream.buffer.spare_slots = 4;
            let guarded = crate::net::NetworkGuard {
                guard,
                messages: 2,
                rate: None,
            };
            let publication = a
                .add_guarded_network_publication(lanes, &there, guarded)
                .unwrap();
            // The queue of the lane opens with the session. The others are for controls.
            let lanes = || {
                let device = device.lock().unwrap();
                let lanes = device
                    .rooms
                    .iter()
                    .filter(|room| room.1 != CONTROL_QUEUE_DEPTH);
                lanes.map(|room| room.0).collect::<Vec<_>>()
            };
            pump(&mut [&mut a, &mut b], |drivers| {
                drivers[1].network_image(10, 3).is_some() && !lanes().is_empty()
            });
            let lane_queues = lanes();
            assert_eq!(lane_queues.len(), 1, "{what}");
            {
                let mut device = device.lock().unwrap();
                device.repairs = lane_queues;
                device.repair_fault = Some(RepairFault::Unknown);
                device.busy = Some((Call::Reset, Ok(())));
            }
            let mut lane = a
                .publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap();
            assert!(matches!(
                lane.offer(&[1; 100]).unwrap(),
                OfferOutcome::Accepted { .. }
            ));
            // Its publication asks for the reset, and the backend does not end it.
            pump(&mut [&mut a, &mut b], |_| Device::asked(&device) > 0);
            assert_eq!(device.lock().unwrap().faulted.len(), 1, "{what}");
            let Closed::Now { epoch } = a.close_guard(guard, 2).unwrap() else {
                panic!("{what}: not closed");
            };
            let state = |a: &mut LocalDriver| {
                let ack = a.close_guard_ack(guard, epoch).unwrap();
                assert_eq!(ack.senders.len(), 1, "{what}");
                ack.effective()
            };
            if gone {
                a.remove_aggregate(&publication).unwrap();
                pump(&mut [&mut a, &mut b], |drivers| {
                    // The removal lasts longer than the calls which the device bounds.
                    device.lock().unwrap().asked = 1;
                    assert_ne!(state(drivers[0]), Some(true), "{what}");
                    let left = drivers[0].network_publication_state(&publication);
                    left.is_none()
                });
            }
            let asked = Device::asked(&device);
            pump(&mut [&mut a, &mut b], |drivers| {
                assert_ne!(state(drivers[0]), Some(true), "{what}");
                Device::asked(&device) > asked + 50
            });
            device.lock().unwrap().busy =
                (!reopens).then_some((Call::Reopen, Err(OpenError::NoCapacity)));
            pump(&mut [&mut a, &mut b], |drivers| {
                state(drivers[0]) == Some(true)
            });
            let ack = a.close_guard_ack(guard, epoch).unwrap();
            let crate::guard_ack::SenderAck::Applied { in_flight, .. } = ack.senders[0].1 else {
                panic!("{what}: {ack:?}");
            };
            assert_eq!(in_flight, 0, "{what}");
            // Nobody holds the endpoint of a publication that is gone.
            if !gone {
                let net = a.net.as_ref().unwrap();
                assert_eq!(net.endpoints_failed(), u64::from(!reopens), "{what}");
            }
        }
    }
}

/// karyos#1669: late faults hold all slots of the publisher's lane, so it can
/// send nothing, its heartbeat included. The publisher resets its endpoint by
/// itself, once, and the stream goes on.
#[test]
fn a_stream_goes_on_after_its_lane_lost_all_its_slots() {
    let backend = OsLocal::os();
    let device = Arc::clone(&backend.device);
    let mut a = over(backend, config(ThreadingMode::Shared)).unwrap();
    let mut b = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..8);

    device.lock().unwrap().slot_fault = Some((SlotFault::Held, 8));
    // One at a time, so that the slots go one by one until none is left.
    for message in 8..32 {
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, message..message + 1);
    }
    assert_eq!(device.lock().unwrap().kept.len(), 1);
    assert_eq!(a.net.as_ref().unwrap().reopened(), 1);
}

/// karyos#1677: the network of an idle publisher is gone for less than the
/// liveness timeout of its receiver. The publisher's heartbeats go on after it,
/// so the image is kept, and new data arrives on it.
#[test]
fn an_idle_stream_outlives_a_short_send_error() {
    // Longer than a loaded host stops the test for.
    const LIVENESS: Duration = Duration::from_secs(5);
    let fast = || {
        let agents = AgentConfig {
            image_liveness_timeout: u64::try_from(LIVENESS.as_nanos()).unwrap(),
            sender_heartbeat_interval: 20 * MS,
            ..AgentConfig::default()
        };
        DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                agents,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        }
    };
    let backend = OsLocal::os();
    let device = Arc::clone(&backend.device);
    let mut a = over(backend, fast()).unwrap();
    let mut b = over(OsLocal::os(), fast()).unwrap();
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..8);

    device.lock().unwrap().unreachable = Some(8);
    pump(&mut [&mut a, &mut b], |_| device.lock().unwrap().unsent > 0);
    device.lock().unwrap().unreachable = None;
    let begin = std::time::Instant::now();
    pump(&mut [&mut a, &mut b], |drivers| {
        assert!(
            drivers[1].network_image(10, 3).is_some(),
            "dropped after {:?}",
            begin.elapsed()
        );
        begin.elapsed() > LIVENESS + LIVENESS / 2
    });
    exchange_on(&mut a, &mut b, &mut lane, &mut reader, 8..16);
    assert_eq!(a.net.as_ref().unwrap().reopened(), 0);
}

/// ADR-0128, ADR-0149: every handoff here is longer than the declared bound, so
/// each guarded send is a late exposure. The driver sees one over a backend that
/// reports its handoffs, and refuses the publication over one that does not.
#[cfg(target_os = "linux")]
#[test]
fn a_late_exposure_is_seen_or_the_publication_is_refused() {
    const BOUND: u64 = 1;
    for silent in [false, true] {
        let backend = OsLocal::os();
        let device = Arc::clone(&backend.device);
        device.lock().unwrap().silent = silent;
        let mut a = over(
            backend,
            DriverConfig {
                managed_handoff_bound: BOUND,
                ..config(ThreadingMode::Shared)
            },
        )
        .unwrap();
        let mut b = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
        let _ = b
            .add_network_subscription(10, &channel(ANY_PORT, true))
            .unwrap();
        let there = channel(bound(&b, 10), true);
        let (guard, publication) = match managed_publication(&mut a, &there) {
            Ok(added) => added,
            Err(refused) => {
                assert_eq!(refused, DriverError::ManagedRouteUnsupported);
                assert!(silent, "a backend that reports its handoffs is refused");
                continue;
            }
        };
        let seen = |driver: &LocalDriver| driver.managed_late_exposures(guard).unwrap().1;
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_image(10, 3).is_some() || seen(drivers[0]) > 0
        });
        if seen(&a) == 0 {
            let lane = publication.lane(Lane::ZERO).unwrap();
            let offered = a.publication(lane).unwrap().offer(b"late").unwrap();
            assert!(matches!(offered, OfferOutcome::Accepted { .. }));
        }
        let handoffs = || device.lock().unwrap().withheld.clone();
        pump(&mut [&mut a, &mut b], |drivers| {
            seen(drivers[0]) > 0 || !handoffs().is_empty()
        });
        // The duty after the send reads what the gate reported.
        for _ in 0..3 {
            let _ = a.do_work().unwrap();
        }
        let took: Vec<u64> = handoffs()
            .iter()
            .map(|handoff| handoff.t1.unwrap() - handoff.t0.unwrap())
            .collect();
        assert!(took.iter().all(|took| *took > BOUND), "{took:?}");
        assert!(
            seen(&a) > 0,
            "silent: {silent}; handoffs of {took:?} ns, a bound of {BOUND} ns, none seen; \
             the guard is open: {}",
            a.guard_state(guard).unwrap().open
        );
    }
}

/// ADR-0149: over a backend that does not bound its handoffs only a network
/// publication that names a managed guard is refused, before it has a lane. The
/// guard itself, a local stream behind it and a guard that is not managed stay.
#[test]
fn only_the_publication_of_a_managed_guard_needs_bounded_handoffs() {
    let backend = OsLocal::os();
    backend.device.lock().unwrap().silent = true;
    let mut a = over(backend, config(ThreadingMode::Shared)).unwrap();
    let there = channel(silent().local_addr().unwrap(), true);
    let managed = a.add_managed_guard("managed").unwrap();
    let local = a.add_guard("local").unwrap();
    let guarded = |guard| crate::net::NetworkGuard {
        guard,
        messages: 2,
        rate: None,
    };
    let mut lanes = aggregate(10, 3, 2);
    lanes.stream.buffer.spare_slots = 4;
    let mut timed = lanes.clone();
    timed.stream.buffer.schedule_capacity = 64;

    let streams = a.streams.len();
    let refused = DriverError::ManagedRouteUnsupported;
    let added = a.add_guarded_network_publication(lanes.clone(), &there, guarded(managed));
    assert_eq!(added.unwrap_err(), refused);
    let options = karyos_client::schedule::ScheduleOptions::default();
    let added = a.add_timed_network_publication(timed, &there, Some(guarded(managed)), options);
    assert_eq!(added.unwrap_err(), refused);
    assert_eq!(a.streams.len(), streams, "no lane was made");

    // The same key again.
    let _ = a
        .add_guarded_network_publication(lanes, &there, guarded(local))
        .unwrap();
    let mut stream = aggregate(11, 3, 1).stream;
    stream.buffer.spare_slots = 4;
    let stream = a.add_stream(stream).unwrap();
    a.guard_stream(stream, managed, 2, None).unwrap();
}

/// ADR-0149: the gate of a managed guard has a clock on Linux alone. Elsewhere the
/// driver refuses the publication, also over a backend that answers `true`: it would
/// never send.
#[test]
fn a_managed_guard_needs_a_host_clock_whatever_the_backend_answers() {
    use karyos_io::backend::driver::Backend;

    let backend = OsLocal::os();
    backend.device.lock().unwrap().bounds = true;
    assert!(backend.supports_managed_guards());
    let mut a = over(backend, config(ThreadingMode::Shared)).unwrap();
    let there = channel(silent().local_addr().unwrap(), true);
    let guard = crate::net::NetworkGuard {
        guard: a.add_managed_guard("managed").unwrap(),
        messages: 2,
        rate: None,
    };
    let mut lanes = aggregate(10, 3, 2);
    lanes.stream.buffer.spare_slots = 4;
    let added = a.add_guarded_network_publication(lanes, &there, guard);
    if cfg!(target_os = "linux") {
        let _ = added.unwrap();
    } else {
        assert_eq!(added.unwrap_err(), DriverError::ManagedRouteUnsupported);
    }
}

/// A publication to `there` behind an open managed guard.
#[cfg(target_os = "linux")]
fn managed_publication(
    driver: &mut LocalDriver,
    there: &UdpConfig,
) -> Result<(crate::guards::GuardHandle, AggregateHandle), DriverError> {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};

    let guard = driver.add_managed_guard("managed")?;
    let id = |sequence| ManagedId {
        session: 1,
        sequence,
    };
    let (_, view) = driver.managed_guard(guard, id(1), ManagedRequest::Read)?;
    let token = 1 << 63;
    let cutoff = ManagedCommand::RecoveryCutoff {
        generation: view.generation,
        token,
        until: karyos_sys::host_clock::host_monotonic_ns() + 3_600_000 * MS,
        grant: 1,
    };
    let reopen = ManagedCommand::RecoveryReopen {
        word: view.word,
        generation: view.generation,
        token,
    };
    for (sequence, command) in [(2, cutoff), (3, reopen)] {
        let request = ManagedRequest::Command(command);
        let (outcome, _) = driver.managed_guard(guard, id(sequence), request)?;
        assert_eq!(outcome, ManagedOutcome::Applied);
    }
    let mut config = aggregate(10, 3, 1);
    // For the reservation of the sender and the walker of the guard.
    config.stream.buffer.spare_slots = 4;
    let guarded = crate::net::NetworkGuard {
        guard,
        messages: 2,
        rate: None,
    };
    let publication = driver.add_guarded_network_publication(config, there, guarded)?;
    Ok((guard, publication))
}

/// A constructor that fails drops the backend before it returns, on the
/// thread of its caller. Without a network it says so.
#[test]
fn a_failed_constructor_drops_the_backend() {
    let me = std::thread::current().id();
    let mut late = config(ThreadingMode::Dedicated);
    late.network
        .as_mut()
        .unwrap()
        .stream_defaults
        .publication_linger = u64::MAX;
    for (config, expected) in [
        (DriverConfig::default(), DriverError::BackendWithoutNetwork),
        (late, DriverError::InvalidConfig),
    ] {
        let backend = OsLocal::os();
        let calls = backend.calls.clone();
        assert_eq!(over(backend, config).unwrap_err(), expected);
        assert_eq!(calls.threads(Call::DropBackend), [me], "{expected:?}");
    }
    let text = DriverError::BackendWithoutNetwork.to_string();
    assert!(text.contains("a backend was given") && text.contains("the network is off"));
}

/// The same two failures, and a stream from end to end, of drivers whose
/// streams live in shared regions.
#[cfg(target_os = "linux")]
#[test]
fn an_ipc_driver_takes_a_backend() {
    use karyos_sys::term_bytes::SharedTerms;

    let over = |name: &str, backend, config, hellos| {
        let dir = std::env::temp_dir().join(format!("karyos-ab-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&dir)
            .unwrap();
        let ipc = crate::admission::IpcConfig {
            max_pending_hellos: hellos,
            ..ipc_config(&dir)
        };
        let made = EmbeddedDriver::<SharedTerms, OsLocal>::with_ipc_backend(
            config,
            ipc,
            Box::new(SystemClock::new()),
            backend,
        );
        (made, dir)
    };
    let me = std::thread::current().id();
    for (config, hellos, expected) in [
        (
            DriverConfig::default(),
            2,
            DriverError::BackendWithoutNetwork,
        ),
        (config(ThreadingMode::Shared), 0, DriverError::InvalidConfig),
    ] {
        let backend = OsLocal::os();
        let calls = backend.calls.clone();
        let (made, dir) = over("refused", backend, config, hellos);
        assert_eq!(made.unwrap_err(), expected);
        assert_eq!(calls.threads(Call::DropBackend), [me], "{expected:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }
    let (a, a_dir) = over("a", OsLocal::os(), config(ThreadingMode::Shared), 2);
    let (b, b_dir) = over("b", OsLocal::os(), config(ThreadingMode::Shared), 2);
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    exchange(&mut a, &mut b, &publication, &mut reader, 64);
    drop((reader, a, b));
    for dir in [a_dir, b_dir] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(target_os = "linux")]
fn ipc_config(dir: &std::path::Path) -> crate::admission::IpcConfig {
    let timeout = 5_000_000_000;
    crate::admission::IpcConfig {
        dir: dir.to_path_buf(),
        max_pending_hellos: 2,
        hello_timeout: timeout,
        max_outbound_per_client: 8,
        fetch_deadline: timeout,
        max_exports_per_client: 16,
        max_fetches_per_client: 4,
        max_regions_per_fetch: 4,
        max_fetch_bytes: 1 << 30,
        max_tools: crate::admission::DEFAULT_MAX_TOOLS,
        client_send_buffer: None,
    }
}

/// A multicast channel whose two paths have addresses for documentation
/// (RFC 5737), which no host has.
fn unknown_paths() -> UdpConfig {
    let path = |last| Interface::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)));
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 0, 1], free_port())),
            ttl: Some(0),
        },
        interface: None,
        paths: vec![path(1), path(2)],
        ..channel(ANY_PORT, true)
    }
}

/// The backend says at the start whether it isolates paths.
#[test]
fn the_backend_says_whether_it_isolates_paths() {
    for isolates in [false, true] {
        let mut backend = OsLocal::os();
        backend.isolates = isolates;
        let mut driver = over(backend, config(ThreadingMode::Shared)).unwrap();
        assert_eq!(driver.net.as_ref().unwrap().paths_isolated(), isolates);
        if !isolates {
            let refused = driver.add_network_subscription(10, &unknown_paths());
            assert_eq!(refused.unwrap_err(), DriverError::UnsupportedChannel);
        }
    }
}

/// A refusal of the operating system's names the address it does not know,
/// but over the default backend it stays as it was.
#[test]
fn a_refused_path_names_the_address_that_the_system_does_not_know() {
    use crate::net::subscribe::path_refusal;

    let refused = DriverError::UnsupportedChannel;
    let unknown = DriverError::UnknownInterface {
        interface: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    };
    let mut channel = unknown_paths();
    let os_local = OsLocal::os();
    os_local.device.lock().unwrap().interfaces = vec![(LOOPBACK, 1)];
    assert_eq!(path_refusal(&channel, &os_local, refused), unknown);
    assert_eq!(
        path_refusal(&channel, &DefaultBackend::default(), refused),
        refused
    );
    channel.paths = vec![
        Interface::Address(LOOPBACK),
        Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    ];
    assert_eq!(path_refusal(&channel, &os_local, refused), refused);

    // Only Linux looks the interfaces up.
    #[cfg(target_os = "linux")]
    {
        let mut backend = OsLocal::os();
        backend.isolates = true;
        let mut driver = over(backend, config(ThreadingMode::Shared)).unwrap();
        let answer = driver.add_network_subscription(10, &unknown_paths());
        assert_eq!(answer.unwrap_err(), unknown);
        let answer = driver.add_network_publication(aggregate(11, 3, 1), &unknown_paths());
        assert_eq!(answer.unwrap_err(), unknown);
    }
}

/// A backend that isolates paths has to say on which interface each path to a group
/// is. Over one that does not, a publication that the system's sockets serve is
/// refused, and a subscription has its first path alone.
#[cfg(target_os = "linux")]
#[test]
fn paths_over_a_backend_that_hides_its_interfaces_are_not_told_apart() {
    let mut paths = unknown_paths();
    paths.paths = vec![
        Interface::Address(LOOPBACK),
        Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    ];
    let mut names = OsLocal::os();
    names.isolates = true;
    let mut driver = over(names, config(ThreadingMode::Shared)).unwrap();
    if let Err(error) = driver.add_network_publication(aggregate(11, 3, 1), &paths) {
        crate::test_ports::skipped("host", format!("no second path to a group: {error}"));
        return;
    }
    let _ = driver.add_network_subscription(10, &paths).unwrap();
    assert_eq!(driver.network_path_counters(), (0, 0));

    let mut hides = Local::new();
    hides.isolates = true;
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        hides,
    )
    .unwrap();
    let refused = DriverError::UnsupportedChannel;
    let added = driver.add_network_publication(aggregate(11, 3, 1), &paths);
    assert_eq!(added.unwrap_err(), refused);
    let _ = driver.add_network_subscription(10, &paths).unwrap();
    assert_eq!(driver.network_path_counters(), (1, 1));
    paths.paths.reverse();
    // A first path without an address needs its interface (ADR-0158).
    let refused = DriverError::UnknownInterface {
        interface: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let added = driver.add_network_subscription(11, &paths);
    assert_eq!(added.unwrap_err(), refused);
    assert_eq!(driver.network_path_counters(), (1, 1));
}

/// Paired unicast paths have their check of the routes. The interface that a backend
/// reports for their endpoints is not compared, but that of paths to a group is.
#[cfg(target_os = "linux")]
#[test]
fn paired_paths_are_not_compared_by_the_reported_interface() {
    let label = "paired_paths_are_not_compared_by_the_reported_interface";
    let Some(paired) = paired_paths_here(label, true) else {
        return;
    };
    let mut backend = OsLocal::os();
    backend.isolates = true;
    backend.interface = Some(7);
    let mut driver = over(backend, config(ThreadingMode::Shared)).unwrap();
    let _ = driver.add_network_subscription(10, &paired).unwrap();
    let _ = driver
        .add_network_publication(aggregate(10, 4, 1), &paired)
        .unwrap();
    assert_eq!(driver.network_path_counters(), (0, 0));

    let mut group = unknown_paths();
    group.paths = paired.paths;
    let _ = driver.add_network_subscription(11, &group).unwrap();
    assert_eq!(driver.network_path_counters(), (0, 1));
    let added = driver.add_network_publication(aggregate(11, 3, 1), &group);
    assert_eq!(added.unwrap_err(), DriverError::UnsupportedChannel);
    assert_eq!(driver.network_path_counters(), (1, 1));
}

/// An add at the address of an endpoint that fails for good is refused as
/// retryable while a half of it is out, and opens a new endpoint once the
/// failed one has gone.
#[test]
fn an_add_waits_for_a_failing_endpoint_to_go() {
    let mut backend = Local::new();
    backend.refuse = Some(AgentKind::Sender);
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap();
    // Scripted sockets: nothing binds the port.
    let there = channel(SocketAddr::new(LOOPBACK, 4001), true);
    let first = driver.add_network_subscription(10, &there).unwrap();
    let _ = driver.do_work().unwrap();
    for stream in [10, 11] {
        let refused = driver.add_network_subscription(stream, &there);
        assert_eq!(refused.unwrap_err(), DriverError::NetworkBusy);
    }
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints_failed() == 1
    });
    let next = driver.add_network_subscription(11, &there).unwrap();
    assert_ne!(next.endpoint(), first.endpoint());
}

/// An add that finds no free queue in the backend fails for good, also at an
/// address that closed a moment ago, where an address in use is retryable.
#[test]
fn an_add_without_a_free_queue_is_final() {
    let mut device = Arc::default();
    let (mut driver, endpoint) = over_device(|backend| device = Arc::clone(&backend.device));
    let there = SocketAddr::new(LOOPBACK, 4001);
    let net = driver.net.as_mut().unwrap();
    net.release_send_endpoint(endpoint);
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    let in_use = OpenError::Os {
        operation: "bind",
        errno: karyos_io::sockets::ops::Errno::ADDRINUSE.raw(),
    };
    // ADR-0150: what the backend cannot do for a group has an error of its own. A
    // failure of the system has not, and neither has another field.
    let of = |field| OpenError::InvalidConfig { field, value: 1 };
    let group_tx = |field| DriverError::GroupTxUnsupported { field };
    for (error, answer) in [
        (of("group_tx"), group_tx("group_tx")),
        (of("group_tx.loopback"), group_tx("group_tx.loopback")),
        (of("local"), DriverError::NetworkEndpoint),
    ] {
        device.lock().unwrap().busy = Some((Call::Open, Err(error)));
        let net = driver.net.as_mut().unwrap();
        let refused = net.hold_send_endpoint(SocketAddr::new(LOOPBACK, 0), Some(3));
        assert_eq!(refused, Err(answer), "{error:?}");
    }
    for (error, answer) in [
        (OpenError::NoCapacity, DriverError::NetworkEndpoint),
        (in_use, DriverError::NetworkBusy),
    ] {
        device.lock().unwrap().busy = Some((Call::Open, Err(error)));
        let refused = driver.add_network_subscription(11, &channel(there, true));
        assert_eq!(refused.unwrap_err(), answer, "{error:?}");
    }
}

/// A half that stays out past the bound, of an endpoint that had failed before,
/// has one record of its own beside the one with the first error.
#[test]
fn an_overdue_half_has_a_record_of_its_own() {
    let mut backend = Local::new();
    backend.refuse = Some(AgentKind::Sender);
    backend.detach_bound = Some(std::time::Duration::ZERO);
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap();
    let there = channel(SocketAddr::new(LOOPBACK, 4001), true);
    let failing = driver.add_network_subscription(10, &there).unwrap();
    // More commands than the receiver serves in two cycles, before the call for
    // its half.
    let links = driver.net.as_ref().unwrap().links();
    for token in 0..40 {
        links.receiver.ping(token).unwrap();
    }
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints_failed() == 1
    });
    for _ in 0..50 {
        let _ = driver.do_work().unwrap();
    }
    let records = records(&driver);
    let id = u64::from(failing.endpoint().0);
    let of = |wanted: ErrorCode| {
        let mut found = records.iter().filter(|(code, ..)| *code == wanted as u32);
        let (_, key, message) = found.next().unwrap();
        assert!(found.next().is_none(), "{records:?}");
        (*key, message.as_str())
    };
    let (key, message) = of(ErrorCode::EndpointHalfOverdue);
    assert_eq!(key, [id, 2]);
    assert!(
        message.contains("receiving half") && message.contains("0ns"),
        "{message}"
    );
    let (key, message) = of(ErrorCode::EndpointFailed);
    assert_eq!(key, [id, 0]);
    assert!(message.contains("cannot open the endpoint"), "{message}");
}

/// A multicast endpoint that fails, or is being reset, makes an add of its
/// group wait on its own interface only (scripted interfaces), if the backend
/// isolates paths; else on any. One that names no interface can mean either, so
/// it waits too.
#[test]
fn an_add_on_another_interface_does_not_wait() {
    let group = SocketAddr::from(([239, 255, 0, 1], 4001));
    let on = |interface: [u8; 4], port| UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::new(group.ip(), port),
            ttl: None,
        },
        interface: Some(Interface::Address(IpAddr::from(interface))),
        ..channel(group, true)
    };
    let (one, other) = ([10, 77, 0, 1], [10, 78, 0, 1]);
    for (resets, isolates) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut backend = Local::new();
        backend.isolates = isolates;
        backend.refuse = (!resets).then_some(AgentKind::Sender);
        let mut driver = EmbeddedDriver::with_backend(
            config(ThreadingMode::Shared),
            Box::new(SystemClock::new()),
            backend,
        )
        .unwrap();
        let first = driver.add_network_subscription(10, &on(one, 4001)).unwrap();
        let _ = driver.do_work().unwrap();
        let net = driver.net.as_mut().unwrap();
        if resets {
            net.endpoints.reset(&net.links, first.endpoint()).unwrap();
        } else {
            assert!(net.endpoints.is_failing(first.endpoint()));
            let same = driver.add_network_subscription(11, &on(one, 4001));
            assert_eq!(same.unwrap_err(), DriverError::NetworkBusy);
        }
        let any = driver.add_network_subscription(11, &on([0; 4], 4001));
        assert_eq!(any.unwrap_err(), DriverError::NetworkBusy, "{resets}");
        let second = driver.add_network_subscription(11, &on(other, 4001));
        if isolates {
            assert_ne!(second.unwrap().endpoint(), first.endpoint(), "{resets}");
            continue;
        }
        assert_eq!(second.unwrap_err(), DriverError::NetworkBusy, "{resets}");
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.reopened() == 1 || net.endpoints.is_empty()
        });
        let second = driver.add_network_subscription(11, &on(other, 4001));
        assert_ne!(second.unwrap().endpoint(), first.endpoint(), "{resets}");
    }
}

/// An etf add whose priority is held only by an endpoint that fails for good,
/// or that nobody uses any more, is retryable. One in use still refuses it.
#[test]
fn an_etf_add_waits_for_a_failing_endpoint_to_go() {
    let etf = karyos_io::backend::EtfQueue::new(7, 3, 100_000);
    let shared = DriverError::TimedNetworkUnsupported {
        reason: crate::error::TimedNetworkUnsupported::EtfPriorityShared,
    };
    let bind = SocketAddr::new(LOOPBACK, 0);
    for fails in [false, true] {
        let mut backend = Local::new();
        backend.refuse = fails.then_some(AgentKind::Sender);
        let mut driver = EmbeddedDriver::with_backend(
            config(ThreadingMode::Shared),
            Box::new(SystemClock::new()),
            backend,
        )
        .unwrap();
        let net = driver.net.as_mut().unwrap();
        let first = net.hold_etf_endpoint(bind, etf).unwrap();
        assert_eq!(net.hold_etf_endpoint(bind, etf), Err(shared), "in use");
        if fails {
            let _ = driver.do_work().unwrap();
        } else {
            net.release_send_endpoint(first);
        }
        let net = driver.net.as_mut().unwrap();
        let busy = Err(DriverError::NetworkBusy);
        assert_eq!(net.hold_etf_endpoint(bind, etf), busy, "{fails}");
        pump(&mut [&mut driver], |drivers| {
            drivers[0].net.as_ref().unwrap().endpoints.is_empty()
        });
        let net = driver.net.as_mut().unwrap();
        assert_ne!(net.hold_etf_endpoint(bind, etf).unwrap(), first);
    }
}

/// A driver over scripted sockets, so nothing binds a port, with a
/// subscription, whose endpoint is attached.
fn over_device(device: impl FnOnce(&mut Local)) -> (EmbeddedDriver<HeapTerms, Local>, EndpointId) {
    let mut backend = Local::new();
    device(&mut backend);
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap();
    let there = channel(SocketAddr::new(LOOPBACK, 4001), true);
    let endpoint = driver
        .add_network_subscription(10, &there)
        .unwrap()
        .endpoint();
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.endpoints.is_active(endpoint)
    });
    (driver, endpoint)
}

/// A reset that waits for the device is no work, so the conductor's idle
/// strategy is reached, and each cycle asks once. It ends once the device
/// is ready.
#[test]
fn a_reset_that_waits_for_the_device_is_no_work() {
    let mut device = Arc::default();
    let (mut driver, endpoint) = over_device(|backend| device = Arc::clone(&backend.device));
    device.lock().unwrap().busy = Some((Call::Reset, Ok(())));
    let net = driver.net.as_mut().unwrap();
    net.endpoints.reset(&net.links, endpoint).unwrap();
    pump(&mut [&mut driver], |_| Device::asked(&device) >= 1);
    for _ in 0..10 {
        let asked = Device::asked(&device);
        assert_eq!(driver.do_work(), Ok(0));
        assert_eq!(Device::asked(&device), asked + 1);
    }
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.reopened() == 1 && net.endpoints.is_active(endpoint)
    });
}

/// A TX half has work of its own and nothing is sent: an idle driver lets it do
/// that work, in every mode.
#[test]
fn an_idle_driver_lets_a_half_do_its_work() {
    for mode in MODES {
        let backend = Local::new();
        let device = Arc::clone(&backend.device);
        let clock = Box::new(SystemClock::new());
        let mut driver = EmbeddedDriver::with_backend(config(mode), clock, backend).unwrap();
        let there = channel(SocketAddr::new(LOOPBACK, 4001), true);
        let endpoint = driver
            .add_network_subscription(10, &there)
            .unwrap()
            .endpoint();
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.endpoints.is_active(endpoint)
        });
        for _ in 0..3 {
            device.lock().unwrap().works = true;
            pump(&mut [&mut driver], |_| !device.lock().unwrap().works);
        }
    }
}

/// The records of `driver`'s error log.
fn records<B: Backend>(driver: &EmbeddedDriver<HeapTerms, B>) -> Vec<(u32, [u64; 2], String)> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        found.push((record.code, record.key, record.message.to_string()));
    });
    found
}

/// karyos#1636: a publisher on port 0 whose new port fails to open too has
/// not moved: no count and no record of a move, only the failure.
#[test]
fn a_move_that_fails_is_not_shown_as_a_move() {
    let backend = OsLocal::os();
    let device = Arc::clone(&backend.device);
    let mut a = over(backend, config(ThreadingMode::Shared)).unwrap();
    let mut b = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    // Traffic first, so that the publication acts on the reset.
    exchange(&mut a, &mut b, &publication, &mut reader, 16);
    let in_use = OpenError::Os {
        operation: "bind",
        errno: karyos_io::sockets::ops::Errno::ADDRINUSE.raw(),
    };
    device.lock().unwrap().busy = Some((Call::Reopen, Err(in_use)));
    force_reset(&a, &publication);
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints_failed() == 1
    });
    assert_eq!(Device::asked(&device), 2, "its own port, then a new one");
    assert_eq!(a.net.as_ref().unwrap().ports_moved(), 0);
    assert_eq!(cells(&a, "endpoint ports moved")[0].0, 0);
    let codes: Vec<u32> = records(&a).iter().map(|(code, ..)| *code).collect();
    assert_eq!(codes, [ErrorCode::EndpointFailed as u32]);
}

/// In Shared mode no reset runs into a bound of zero: the conductor starts it
/// for an agent in the same call of the table that looks at the bounds.
#[test]
fn a_reset_in_shared_mode_keeps_a_bound_of_zero() {
    let zero = |backend: &mut Local| backend.detach_bound = Some(std::time::Duration::ZERO);
    let (mut driver, endpoint) = over_device(zero);
    let links = driver.net.as_ref().unwrap().links();
    assert!(links.sender.post_event(AgentEvent::ResetRequested {
        endpoint,
        standing: None,
    }));
    pump(&mut [&mut driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        assert_eq!(net.endpoints_failed(), 0);
        net.reopened() == 1 && net.endpoints.is_active(endpoint)
    });
}

/// The calls that the endpoint table owes come before the removals that waited
/// for room: a retirement takes the one slot that the agent made.
#[test]
fn a_retirement_goes_before_the_removals_that_wait() {
    let mut config = config(ThreadingMode::Shared);
    let agents = &mut config.network.as_mut().unwrap().agents;
    (agents.command_capacity, agents.command_budget) = (2, 1);
    let mut driver =
        EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), Local::new()).unwrap();
    let held = [(10, 4001), (11, 4002), (12, 4002)].map(|(stream, port)| {
        let there = channel(SocketAddr::new(LOOPBACK, port), true);
        let held = driver.add_network_subscription(stream, &there).unwrap();
        pump(&mut [&mut driver], |drivers| {
            let net = drivers[0].net.as_ref().unwrap();
            net.endpoints.is_active(held.endpoint())
        });
        for _ in 0..8 {
            let _ = driver.do_work().unwrap();
        }
        held
    });
    let net = driver.net.as_mut().unwrap();
    net.remove_subscription_later(held[0]);
    assert_eq!(net.fill_receiver_ring(), 1);
    net.remove_subscription_later(held[1]);
    net.remove_subscription_later(held[2]);
    assert_eq!(net.pending_unsubscribes(), 2);
    let _ = driver.do_work().unwrap();
    let net = driver.net.as_ref().unwrap();
    assert!(!net.endpoints.is_active(held[0].endpoint()), "called back");
    assert_eq!(net.pending_unsubscribes(), 2, "they come after it");
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
}

/// A backend that has nothing left to serve ends the driver (ADR-0145 rule
/// 9), here without any endpoint, in every mode: one error, one record and the
/// terminal state. It is polled on until the close, and its answer no longer
/// counts.
#[test]
fn a_backend_with_nothing_left_ends_the_driver() {
    let conductor = std::thread::current().id();
    for mode in MODES {
        let backend = OsLocal::os();
        let (device, calls) = (Arc::clone(&backend.device), backend.calls.clone());
        let mut driver = over(backend, config(mode)).unwrap();
        for polls in 1..4 {
            driver.do_work().unwrap();
            assert_eq!(Device::polls(&device), polls, "once per cycle");
        }
        assert!(!driver.is_terminal());
        device.lock().unwrap().ended = true;
        assert_eq!(driver.do_work(), Err(DriverError::BackendEnded), "{mode:?}");
        assert!(driver.is_terminal(), "{mode:?}");
        for polls in 5..8 {
            driver.do_work().unwrap();
            assert_eq!(Device::polls(&device), polls, "{mode:?}");
        }
        let records = records(&driver);
        let [(code, key, message)] = &records[..] else {
            panic!("{mode:?}: {records:?}");
        };
        assert_eq!((*code, *key), (ErrorCode::BackendEnded as u32, [0, 0]));
        assert!(message.contains("nothing left to serve") && message.contains("terminal"));
        assert_eq!(calls.threads(Call::Poll), [conductor], "{mode:?}");
        let _ = driver.close_network();
        let polls = Device::polls(&device);
        let _ = driver.do_work();
        assert_eq!(Device::polls(&device), polls, "closed: {mode:?}");
    }
}

/// The backend is polled on after an agent has failed. When its end comes in
/// the cycle of that failure or later, it is the error of the cycle, and the
/// error log has both, once each.
#[test]
fn a_backend_can_end_after_an_agent_failed() {
    let agent = AgentKind::Receiver;
    let failed = Err(DriverError::NetworkAgent { agent });
    for cycles in [0, 1, 3] {
        let mut device = Arc::default();
        let (mut driver, _) = over_device(|backend| device = Arc::clone(&backend.device));
        let links = driver.net.as_ref().unwrap().links();
        links.receiver.post(|_reply| AgentCommand::Panic).unwrap();
        for _ in 0..cycles {
            let polls = Device::polls(&device);
            assert_eq!(driver.do_work(), failed);
            assert_eq!(Device::polls(&device), polls + 1);
        }
        assert!(!driver.is_terminal());
        device.lock().unwrap().ended = true;
        assert_eq!(driver.do_work(), Err(DriverError::BackendEnded), "{cycles}");
        assert!(driver.is_terminal(), "{cycles}");
        assert_eq!(driver.do_work(), failed, "{cycles}");
        let codes: Vec<_> = records(&driver)
            .iter()
            .map(|(code, key, _)| (*code, *key))
            .collect();
        let expected = [
            (ErrorCode::NetworkAgentFailed as u32, [2, 0]),
            (ErrorCode::BackendEnded as u32, [0, 0]),
        ];
        assert_eq!(codes, expected, "{cycles}");
    }
}

/// The end of the last port also ends the driver when it shows in a failed
/// open, or in a reset or a retirement past the bound of the backend. The
/// endpoint still fails with its own reason.
#[test]
fn a_backend_can_end_with_an_endpoint_that_fails() {
    for call in [Call::Open, Call::Reset, Call::Retire] {
        let mut device = Arc::default();
        let (mut driver, endpoint) = over_device(|backend| device = Arc::clone(&backend.device));
        *device.lock().unwrap() = Device {
            busy: Some((call, Err(OpenError::BoundExpired))),
            ended: true,
            ..Device::default()
        };
        let net = driver.net.as_mut().unwrap();
        match call {
            Call::Open => {
                let there = channel(SocketAddr::new(LOOPBACK, 4002), true);
                let refused = driver.add_network_subscription(11, &there);
                assert_eq!(refused.unwrap_err(), DriverError::NetworkEndpoint);
            }
            Call::Reset => net.endpoints.reset(&net.links, endpoint).unwrap(),
            _ => net.release_send_endpoint(endpoint),
        }
        assert_eq!(driver.do_work(), Err(DriverError::BackendEnded), "{call:?}");
        assert!(driver.is_terminal(), "{call:?}");
        let failed = u64::from(call != Call::Open);
        pump(&mut [&mut driver], |drivers| {
            drivers[0].net.as_ref().unwrap().endpoints_failed() == failed
        });
        let records = records(&driver);
        let of = |wanted: ErrorCode| {
            let found = records.iter().filter(|(code, ..)| *code == wanted as u32);
            u64::try_from(found.count()).unwrap()
        };
        assert_eq!(of(ErrorCode::BackendEnded), 1, "{call:?}");
        assert_eq!(of(ErrorCode::EndpointFailed), failed, "{call:?}");
    }
}

/// A close over a backend whose endpoints need time, which it learns only from
/// `poll`: it waits for them in every mode, and one past its bound ends too.
#[test]
fn a_close_waits_for_the_backend() {
    for mode in MODES {
        for expires in [false, true] {
            let backend = OsLocal::os();
            let device = Arc::clone(&backend.device);
            let mut driver = over(backend, config(mode)).unwrap();
            for stream in [10, 11] {
                driver
                    .add_network_subscription(stream, &channel(ANY_PORT, true))
                    .unwrap();
            }
            pump(&mut [&mut driver], |drivers| {
                let net = drivers[0].net.as_ref().unwrap();
                net.send_endpoints
                    .iter()
                    .all(|row| net.endpoints.is_active(row.endpoint))
            });
            let open = driver.net.as_ref().unwrap().endpoints.len();
            *device.lock().unwrap() = Device {
                takes: Some(20_000_000),
                expires,
                ..Device::default()
            };
            let began = std::time::Instant::now();
            let shutdown = driver.close_network().unwrap();
            assert!(began.elapsed() >= std::time::Duration::from_millis(20));
            assert!(shutdown.agents_stopped, "{mode:?}");
            let ended = (shutdown.endpoints_retired, shutdown.endpoints_dropped);
            let expected = if expires { (0, open) } else { (open, 0) };
            assert_eq!(ended, expected, "{mode:?}");
            let of_failed = records(&driver)
                .into_iter()
                .filter(|(code, ..)| *code == ErrorCode::EndpointFailed as u32);
            assert_eq!(of_failed.count(), if expires { open } else { 0 });
        }
    }
}

/// After an agent has failed a reset in progress stands still, while the
/// backend is polled on. The close finishes it, and its endpoint is dropped.
#[test]
fn a_reset_stands_still_after_an_agent_failed() {
    let (mut device, mut calls) = (Arc::default(), None);
    let (mut driver, endpoint) = over_device(|backend| {
        device = Arc::clone(&backend.device);
        calls = Some(backend.calls.clone());
    });
    device.lock().unwrap().busy = Some((Call::Reset, Ok(())));
    let net = driver.net.as_mut().unwrap();
    net.endpoints.reset(&net.links, endpoint).unwrap();
    pump(&mut [&mut driver], |_| Device::asked(&device) >= 1);
    let links = driver.net.as_ref().unwrap().links();
    links.sender.post(|_reply| AgentCommand::Panic).unwrap();
    assert!(driver.do_work().is_err());
    let seen = || {
        let device = device.lock().unwrap();
        (device.asked, device.polls)
    };
    let (asked, polls) = seen();
    for _ in 0..5 {
        assert!(driver.do_work().is_err());
    }
    assert_eq!(seen(), (asked, polls + 5));

    device.lock().unwrap().busy = None;
    let shutdown = driver.close_network().unwrap();
    assert_eq!(shutdown.endpoints_retired, 0);
    assert_eq!(shutdown.endpoints_dropped, 1);
    let calls = calls.unwrap();
    assert!(calls.threads(Call::Reopen).is_empty() && calls.threads(Call::Retire).is_empty());
    assert_eq!(calls.threads(Call::DropEndpoint).len(), 1);
}

/// An add that cannot share an endpoint is refused as retryable from the
/// start of its reset to the end: then the endpoint retires here, since nobody
/// holds it, and the add opens a new one.
#[test]
fn an_add_waits_for_a_reset_at_its_address() {
    let (mut driver, endpoint) = over_device(|_| {});
    let there = SocketAddr::new(LOOPBACK, 4001);
    let add = |driver: &mut EmbeddedDriver<HeapTerms, Local>, share| {
        let net = driver.net.as_mut().unwrap();
        net.hold_for(there, Groups::None, EndpointPurpose::Data, share)
    };
    let net = driver.net.as_mut().unwrap();
    net.endpoints.reset(&net.links, endpoint).unwrap();
    assert_eq!(
        add(&mut driver, true),
        Ok(endpoint),
        "a shared one joins it"
    );
    let net = driver.net.as_mut().unwrap();
    net.release_send_endpoint(endpoint);
    net.release_send_endpoint(endpoint);
    let mut refused = 0;
    let next = loop {
        match add(&mut driver, false) {
            Err(DriverError::NetworkBusy) => refused += 1,
            added => break added.unwrap(),
        }
        assert!(refused < 1000);
        let _ = driver.do_work().unwrap();
    };
    assert_ne!(next, endpoint);
    let net = driver.net.as_ref().unwrap();
    assert_eq!(net.reopened(), 1);
    assert_eq!(net.endpoints.len(), 1, "the reset one retired first");
}

/// `Debug` asks nothing of the backend, which has none here, and shows
/// nothing of it.
#[test]
fn a_driver_is_debug_over_any_backend() {
    fn debug<B: Backend>(
        driver: &EmbeddedDriver<HeapTerms, B>,
        shutdown: &NetworkShutdown<HeapTerms, B>,
    ) -> String {
        format!("{driver:?} {shutdown:?}")
    }
    let mut driver = over(OsLocal::os(), config(ThreadingMode::Dedicated)).unwrap();
    let shutdown = driver.close_network().unwrap();
    let text = debug(&driver, &shutdown);
    assert!(text.contains("EmbeddedDriver {") && text.contains("NetworkShutdown {"));
    assert!(
        !text.contains("Local") && !text.contains("Sockets"),
        "{text}"
    );
}

/// The driver over halves that are not `Send` is not `Send` (ADR-0145 rule
/// 4): with it, the last line would name two impls and not compile.
#[test]
fn a_driver_over_halves_that_are_not_send_is_not_send() {
    trait Ambiguous<A> {
        fn once() {}
    }
    struct IsSend;
    impl<T> Ambiguous<()> for T {}
    impl<T: Send> Ambiguous<IsSend> for T {}
    <LocalDriver as Ambiguous<_>>::once();
}

/// The methods of the driver are there over any backend: one of each `impl`
/// block that has one for this module. A block without `B` still compiles
/// and is there for the default backend only, so the sources are read too.
#[test]
fn every_method_of_the_driver_is_there_over_any_backend() {
    let _ = LocalDriver::set_network_trace_hook;
    let _ = LocalDriver::deregister_guard_sender;
    let _ = LocalDriver::recording_reader;
    let _ = LocalDriver::generations;
    let _ = LocalDriver::connect;
    let _ = LocalDriver::fences_pending;
    let _ = LocalDriver::finish_replay;
    #[cfg(target_os = "linux")]
    let _ = LocalDriver::held_hellos;
    let _ = LocalDriver::ipc_stream;
    let _ = LocalDriver::network_image;
    let _ = LocalDriver::network_subscription_address;
    let _ = LocalDriver::add_network_publication;
    let _ = LocalDriver::wire_key_counters;
    let _ = LocalDriver::add_image_aggregate;
    let _ = LocalDriver::do_work;

    // The constructors of the default backend, and nothing else.
    let allowed = ["EmbeddedDriver<HeapTerms>", "EmbeddedDriver<SharedTerms>"];
    let mut blocks = 0;
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    let mut found = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for part in source.split("\nimpl").skip(1) {
                let head = part.split('{').next().unwrap().trim();
                let Some((_, driver)) = head.split_once("EmbeddedDriver") else {
                    continue;
                };
                blocks += 1;
                if !driver.ends_with(", B>") {
                    found.push(format!("EmbeddedDriver{driver}"));
                }
            }
        }
    }
    found.sort();
    assert_eq!(found, allowed, "a block for the default backend only");
    assert!(blocks >= 18, "{blocks}");
}

/// karyos#1603: a backend with interfaces of its own admits redundant
/// paths on distinct interfaces and refuses two owned addresses on one
/// interface with `UnsupportedChannel` (not `UnknownInterface`).
#[test]
fn a_backend_with_its_own_interfaces_admits_distinct_paths_and_refuses_shared() {
    let addr_a = Ipv4Addr::new(198, 51, 100, 1);
    let addr_b = Ipv4Addr::new(198, 51, 100, 2);
    let addr_c = Ipv4Addr::new(198, 51, 100, 3);
    let group = SocketAddr::from(([239, 255, 0, 12], 4012));

    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces =
        vec![(addr_a.into(), 1), (addr_b.into(), 2), (addr_c.into(), 1)];
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap();

    let distinct = UdpConfig {
        destination: Destination::Multicast {
            group,
            ttl: Some(0),
        },
        interface: None,
        paths: vec![
            Interface::Address(IpAddr::V4(addr_a)),
            Interface::Address(IpAddr::V4(addr_b)),
        ],
        ..channel(group, true)
    };
    driver.add_network_subscription(10, &distinct).unwrap();
    driver
        .add_network_publication(aggregate(12, 3, 1), &distinct)
        .unwrap();

    let shared = UdpConfig {
        paths: vec![
            Interface::Address(IpAddr::V4(addr_a)),
            Interface::Address(IpAddr::V4(addr_c)),
        ],
        ..distinct
    };
    assert_eq!(
        driver.add_network_subscription(11, &shared),
        Err(DriverError::UnsupportedChannel)
    );
    assert!(matches!(
        driver.add_network_publication(aggregate(13, 3, 1), &shared),
        Err(DriverError::UnsupportedChannel)
    ));

    // The driver keeps the answer of its start: no add asks again.
    let asked = &driver.net.as_ref().unwrap().backend().isolation_asked;
    assert_eq!(asked.get(), 1);
}

/// karyos#1569: when a reopened SOLICIT control endpoint opens and its
/// sender half is refused right away, the driver keeps and doubles its
/// backoff pause instead of reopening on every cycle.
#[test]
fn a_reopened_solicit_endpoint_that_fails_again_spaces_its_reopen_tries() {
    use karyos_protocol::channel::Destination;
    use std::time::Instant;

    let mut backend = Local::new();
    backend.refuse = Some(AgentKind::Sender);
    let mut driver = EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap();
    let group = SocketAddr::from(([239, 255, 0, 1], 4001));
    let channel = UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        interface: Some(Interface::Address(IpAddr::from([10, 77, 0, 1]))),
        ..channel(group, true)
    };
    let _ = driver.add_network_subscription(10, &channel).unwrap();
    let begin = Instant::now();
    while begin.elapsed() < Duration::from_millis(500) {
        let _ = driver.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    let failed = driver.net.as_ref().unwrap().endpoints_failed();
    assert!((3..=9).contains(&failed), "{failed}");
}
