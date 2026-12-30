// SPDX-License-Identifier: Apache-2.0

//! The close of an authenticated publication retires its sender without a call of the
//! host, also while a datagram of it is with the backend (karyos#1758).

use super::*;

use karyos_io::sockets::OsSocket;

use crate::agents::control::CONTROL_QUEUE_DEPTH;
use crate::agents::tests::any_backend::{Call, Device, Local, RepairFault};
use crate::clock::SystemClock;

type LocalDriver = EmbeddedDriver<HeapTerms, Local<OsSocket>>;

/// A driver over a backend that the test holds, with the keys of `files`.
fn over(threading: ThreadingMode, files: &[(&'static str, String)]) -> (LocalDriver, Held) {
    let backend = Local::os();
    let device = Arc::clone(&backend.device);
    let config = DriverConfig {
        network: Some(NetworkConfig {
            threading,
            agents: AgentConfig {
                sessions: SessionConfig {
                    alias_quarantine: 20 * MS,
                    ..SessionConfig::default()
                },
                // How long the end of the old session waits, and more than a loaded
                // host stalls.
                image_liveness_timeout: 2_000 * MS,
                ..AgentConfig::default()
            },
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    };
    let clock = Box::new(SystemClock::new());
    let mut driver = EmbeddedDriver::with_backend(config, clock, backend).unwrap();
    let (keys, state) = dirs(&borrowed(files));
    let report = driver
        .start_wire_keys_at(Box::new(keys) as Dir, Box::new(state) as Dir, wall)
        .unwrap();
    assert!(!report.alarm(), "{report:?}");
    (driver, Held(device))
}

struct Held(Arc<Mutex<Device>>);

impl Held {
    /// The queue of the lane, once it is open. The others are for controls.
    fn lanes(
        &self,
    ) -> Vec<(
        karyos_io::backend::InstanceId,
        karyos_io::backend::TxQueueId,
    )> {
        let device = self.0.lock().unwrap();
        let lanes = device
            .rooms
            .iter()
            .filter(|room| room.1 != CONTROL_QUEUE_DEPTH);
        lanes.map(|room| room.0).collect()
    }
}

fn until(
    [publisher, subscriber]: [&mut LocalDriver; 2],
    what: &str,
    mut done: impl FnMut(&mut LocalDriver, &mut LocalDriver) -> bool,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        let _ = publisher.do_work().unwrap();
        let _ = subscriber.do_work().unwrap();
        if done(publisher, subscriber) {
            return;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    let net = publisher.net.as_ref().unwrap();
    panic!("{what}: not reached: {}", net.agent_counters());
}

/// A datagram is of unknown exposure when the guard closes, and the backend does not
/// finish the reset that would settle it. The sender retires all the same. The close
/// is not effective until the backend has finished, and effective after it: the
/// promise of a publication without keys. A host that reads `late` looks for the first
/// time when the sender is gone.
#[test]
fn a_close_waits_for_what_a_retired_authenticated_sender_had_in_flight() {
    for mode in [
        ThreadingMode::Shared,
        ThreadingMode::Dedicated,
        ThreadingMode::SharedNetwork,
    ] {
        for (signs, late) in [(false, true), (true, false)] {
            in_flight_at_the_end(mode, signs, late);
        }
    }
}

fn in_flight_at_the_end(mode: ThreadingMode, signs: bool, late: bool) {
    let what = format!("{mode:?} signs {signs} late {late}");
    let (mut a, held) = over(mode, &publisher_files());
    let (mut b, _) = over(mode, &subscriber_files());
    let security = Security::Authenticated(auth(signs.then(|| authority(control()))));
    b.add_network_subscription_as(
        STREAM,
        &udp(Destination::Unicast(ANY_PORT), security),
        identity(RECEIVER),
    )
    .unwrap();
    let to = b.network_subscription_address(STREAM).unwrap();
    let guard = a.add_guard("authenticated").unwrap();
    assert_eq!(a.reopen_guard(guard, 1, 1), Ok(2));
    let mut config = aggregate(STREAM);
    config.stream.buffer.spare_slots = 4;
    let handle = a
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
    until([&mut a, &mut b], &what, |_, b| {
        b.network_image(STREAM, 1).is_some() && !held.lanes().is_empty()
    });
    let lanes = held.lanes();
    assert_eq!(lanes.len(), 1, "{what}");
    {
        let mut device = held.0.lock().unwrap();
        device.repairs = lanes;
        device.repair_fault = Some(RepairFault::Unknown);
        device.busy = Some((Call::Reset, Ok(())));
    }
    let mut lane = a.publication(handle.lane(Lane::ZERO).unwrap()).unwrap();
    assert!(matches!(
        lane.offer(&[1; 100]).unwrap(),
        OfferOutcome::Accepted { .. }
    ));
    drop(lane);
    until([&mut a, &mut b], &what, |_, _| Device::asked(&held.0) > 0);
    assert_eq!(held.0.lock().unwrap().faulted.len(), 1, "{what}");

    let Closed::Now { epoch } = a.close_guard(guard, 2).unwrap() else {
        panic!("{what}: not closed");
    };
    let effective = |a: &mut LocalDriver| {
        let ack = a.close_guard_ack(guard, epoch).unwrap();
        assert_eq!(ack.senders.len(), 1, "{what}: {ack:?}");
        ack.effective()
    };
    let in_flight = |a: &mut LocalDriver| {
        let ack = a.close_guard_ack(guard, epoch).unwrap();
        let SenderAck::Applied { in_flight, .. } = ack.senders[0].1 else {
            panic!("{what}: {ack:?}");
        };
        in_flight
    };
    // The host asks for no removal: the sender ends by itself.
    let registration = handle.registration();
    until([&mut a, &mut b], &what, |a, _| {
        // It lasts longer than the calls which the device bounds.
        held.0.lock().unwrap().asked = 1;
        if !late {
            assert_ne!(effective(a), Some(true), "{what}");
        }
        a.net.as_ref().unwrap().key_of(registration).is_none()
    });
    let asked = Device::asked(&held.0);
    until([&mut a, &mut b], &what, |a, _| {
        assert_eq!(effective(a), Some(false), "{what}");
        Device::asked(&held.0) > asked + 50
    });
    // It applied the close, and only its datagram holds it.
    assert_eq!(in_flight(&mut a), 1, "{what}");

    held.0.lock().unwrap().busy = None;
    until([&mut a, &mut b], &what, |a, _| effective(a) == Some(true));
    assert_eq!(in_flight(&mut a), 0, "{what}");
}
