// SPDX-License-Identifier: Apache-2.0

//! A multicast subscription whose NAK control group endpoint failed for good
//! gets another one (karyos#1695): when, how often it is tried, what the
//! receiver does meanwhile and what is left when the subscription goes. The
//! failure is a reopen that the backend refuses, as a reset can meet it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use super::*;
use crate::agents::{AgentError, BLOCK_ARMED, BLOCK_ENTERED, BLOCK_RELEASED};
use crate::net::{ControlGroup, MAX_CONTROL_GROUPS, NetworkSubscription};

type Scripted = EmbeddedDriver<HeapTerms, Local>;
type Knobs = Arc<Mutex<Device>>;

const STREAM: i32 = 10;
const FAULT: OpenError = OpenError::Os {
    operation: "open",
    errno: 5,
};

fn at(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([239, 255, 16, last], port))
}

/// A channel to a group with the NAK control group `control`, if any.
fn grouped(control: Option<SocketAddr>, ttl: Option<u8>) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: at(95, 4001),
            ttl,
        },
        interface: Some(Interface::Address(IpAddr::from([10, 77, 0, 1]))),
        nak_control: control.into_iter().collect(),
        ..channel(ANY_PORT, true)
    }
}

/// The channel of most tests.
fn plain() -> UdpConfig {
    grouped(Some(at(96, 4002)), None)
}

fn scripted(config: DriverConfig) -> (Scripted, Knobs) {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let clock = Box::new(SystemClock::new());
    let driver = EmbeddedDriver::with_backend(config, clock, backend).unwrap();
    (driver, device)
}

/// A driver with one subscription, whose control endpoint is active.
fn subscribed(mode: ThreadingMode) -> (Scripted, Knobs, NetworkSubscription, EndpointId) {
    let (mut driver, device) = scripted(config(mode));
    let handle = driver.add_network_subscription(STREAM, &plain()).unwrap();
    let control = wait_control(&mut driver, STREAM, 0, None);
    (driver, device, handle, control)
}

/// The control endpoint of a path of `stream` now.
fn control_of<B: Backend>(
    driver: &EmbeddedDriver<HeapTerms, B>,
    stream: i32,
    path: usize,
) -> Option<EndpointId> {
    driver.net.as_ref().unwrap().control_endpoints(stream)[path]
}

/// Runs `driver` until a path of `stream` has an active control endpoint other
/// than `old`.
fn wait_control<B: Backend>(
    driver: &mut EmbeddedDriver<HeapTerms, B>,
    stream: i32,
    path: usize,
    old: Option<EndpointId>,
) -> EndpointId {
    let mut found = None;
    pump(&mut [driver], |drivers| {
        found = control_of(&*drivers[0], stream, path).filter(|now| Some(*now) != old);
        let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
        found.is_some_and(|now| endpoints.is_active(now))
    });
    found.unwrap()
}

/// Makes `endpoint` fail for good. The driver has done no cycle since when this
/// returns, so what the test then tells the device holds for the first try.
fn fail_for_good<B: Backend>(
    driver: &mut EmbeddedDriver<HeapTerms, B>,
    device: &Knobs,
    endpoint: EndpointId,
) {
    let before = driver.net.as_ref().unwrap().endpoints_failed();
    device.lock().unwrap().busy = Some((Call::Reopen, Err(FAULT)));
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, endpoint).unwrap();
    pump(&mut [driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints_failed() > before
    });
    device.lock().unwrap().busy = None;
}

/// Runs `driver` for `time`, and for some cycles on a slow host.
fn run_for<B: Backend>(driver: &mut EmbeddedDriver<HeapTerms, B>, time: Duration) {
    let begin = Instant::now();
    let mut cycles = 0;
    while begin.elapsed() < time || cycles < 50 {
        let _ = driver.do_work().unwrap();
        cycles += 1;
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// The messages of the `EndpointFailed` records.
fn failures<B: Backend>(driver: &EmbeddedDriver<HeapTerms, B>) -> Vec<String> {
    records(driver)
        .into_iter()
        .filter(|(code, ..)| *code == ErrorCode::EndpointFailed as u32)
        .map(|(.., message)| message)
        .collect()
}

/// The subscription gets a new endpoint, in every mode. The error log has the
/// failure once and does not ask the user to subscribe again. What is asked of
/// the old endpoint later does not reach the new one.
#[test]
fn a_failed_control_group_endpoint_is_replaced() {
    for mode in MODES {
        let (mut driver, device, _handle, old) = subscribed(mode);
        let held = driver.network_held_endpoints();
        fail_for_good(&mut driver, &device, old);
        assert_eq!(control_of(&driver, STREAM, 0), None, "{mode:?}");
        let new = wait_control(&mut driver, STREAM, 0, Some(old));
        assert_ne!(new, old, "{mode:?}");
        assert_eq!(driver.network_held_endpoints(), held, "{mode:?}");
        assert_eq!(driver.network_control_join_failures(), 0, "{mode:?}");
        let failures = failures(&driver);
        assert_eq!(failures.len(), 1, "{mode:?}: {failures:?}");
        assert!(failures[0].contains("opens another"), "{failures:?}");
        assert!(!failures[0].contains("add them again"), "{failures:?}");

        let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
        assert!(endpoints.reset(links, old).is_err(), "{mode:?}");
        run_for(&mut driver, Duration::from_millis(5));
        assert_eq!(control_of(&driver, STREAM, 0), Some(new), "{mode:?}");
        assert!(driver.net.as_ref().unwrap().endpoints.is_active(new));
    }
}

/// Two streams of one group hold one control endpoint, and share the new one.
#[test]
fn the_subscriptions_of_a_control_group_share_the_new_endpoint() {
    let (mut driver, device, _handle, old) = subscribed(ThreadingMode::Shared);
    let _ = driver
        .add_network_subscription(STREAM + 1, &plain())
        .unwrap();
    assert_eq!(control_of(&driver, STREAM + 1, 0), Some(old));
    let held = driver.network_held_endpoints();
    fail_for_good(&mut driver, &device, old);
    let new = wait_control(&mut driver, STREAM, 0, Some(old));
    assert_eq!(
        wait_control(&mut driver, STREAM + 1, 0, Some(old)),
        new,
        "shared"
    );
    assert_eq!(driver.network_held_endpoints(), held);
}

/// A new endpoint that the system refuses is tried again after a pause that
/// doubles, each refusal is counted, and the subscription has its group again
/// once the system gives one.
#[test]
fn a_refused_reopen_is_spaced_and_counted() {
    let (mut driver, device, _handle, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    run_for(&mut driver, Duration::from_millis(500));
    // Due after 10, 30, 70, 150 and 310 ms. A slow host makes fewer.
    let tries = driver.network_control_join_failures();
    assert!((2..=6).contains(&tries), "{tries}");
    assert_eq!(control_of(&driver, STREAM, 0), None);
    device.lock().unwrap().busy = None;
    let _ = wait_control(&mut driver, STREAM, 0, Some(old));
}

/// An endpoint that opens and then fails, over and over, is not replaced in
/// every cycle: the pause goes on from the last one.
#[test]
fn a_new_endpoint_that_fails_again_keeps_the_pause() {
    let mut backend = Local::new();
    backend.refuse = Some(AgentKind::Sender);
    let clock = Box::new(SystemClock::new());
    let mut driver =
        EmbeddedDriver::with_backend(config(ThreadingMode::Shared), clock, backend).unwrap();
    let _ = driver.add_network_subscription(STREAM, &plain()).unwrap();
    let mut seen = Vec::new();
    let begin = Instant::now();
    while begin.elapsed() < Duration::from_millis(500) {
        let _ = driver.do_work().unwrap();
        let now = control_of(&driver, STREAM, 0);
        if now.is_some() && !seen.contains(&now) {
            seen.push(now);
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    assert!((3..=7).contains(&seen.len()), "{seen:?}");
}

/// While another endpoint has the address for a moment the reopen is refused as
/// busy. That is no failed join, and it is tried again until the address is
/// free. The endpoint of the other subscription stays as it is.
#[test]
fn a_reopen_refused_as_busy_waits_for_the_address() {
    let (mut driver, device, _handle, old) = subscribed(ThreadingMode::Shared);
    let other = grouped(Some(at(96, 4002)), Some(5));
    let _ = driver.add_network_subscription(STREAM + 1, &other).unwrap();
    let beside = wait_control(&mut driver, STREAM + 1, 0, None);
    assert_ne!(beside, old, "another ttl has an endpoint of its own");

    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Reset, Ok(())));
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, beside).unwrap();
    let opened = driver.net.as_mut().unwrap().take_open_failure();
    assert!(opened.is_none());
    run_for(&mut driver, Duration::from_millis(100));
    assert_eq!(control_of(&driver, STREAM, 0), None, "it waits");
    assert_eq!(driver.network_control_join_failures(), 0);
    assert!(
        driver.net.as_mut().unwrap().take_open_failure().is_none(),
        "the backend was not asked"
    );
    device.lock().unwrap().busy = None;
    let _ = wait_control(&mut driver, STREAM, 0, Some(old));
    assert_eq!(control_of(&driver, STREAM + 1, 0), Some(beside));
}

/// A subscription that closes while it waits for a new endpoint ends the tries
/// and leaves no endpoint and no table entry; so does one that closes after it
/// got one. With two handles, the first close changes nothing.
#[test]
fn closing_the_subscription_ends_the_tries() {
    for reopened in [false, true] {
        let (mut driver, device, first, old) = subscribed(ThreadingMode::Shared);
        let second = driver.add_network_subscription(STREAM, &plain()).unwrap();
        fail_for_good(&mut driver, &device, old);
        device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
        assert!(driver.remove_network_subscription(second).unwrap());
        pump(&mut [&mut driver], |drivers| {
            drivers[0].network_control_join_failures() > 0
        });
        if reopened {
            device.lock().unwrap().busy = None;
            let _ = wait_control(&mut driver, STREAM, 0, Some(old));
        }
        let tries = driver.network_control_join_failures();
        assert!(driver.remove_network_subscription(first).unwrap());
        device.lock().unwrap().busy = None;
        run_for(&mut driver, Duration::from_millis(100));
        assert_eq!(driver.network_control_join_failures(), tries);
        assert_eq!(driver.network_control_groups_in_use(), 0);
        assert_eq!(driver.network_held_endpoints(), 0);
        assert_eq!(driver.net.as_ref().unwrap().endpoints.len(), 0);
    }
}

/// While it waits, another handle of the key is taken or refused as before the
/// failure: with the same control group and `ttl` only.
#[test]
fn a_second_handle_is_judged_by_the_group_that_is_awaited() {
    let (mut driver, device, _handle, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let _ = driver.add_network_subscription(STREAM, &plain()).unwrap();
    let ttl = grouped(Some(at(96, 4002)), Some(5));
    assert_eq!(
        driver.add_network_subscription(STREAM, &ttl).unwrap_err(),
        DriverError::MulticastTtlMismatch
    );
    device.lock().unwrap().busy = None;
    let _ = wait_control(&mut driver, STREAM, 0, Some(old));
}

/// The new endpoint joins the group that the subscription had, also when the
/// table names another one for its interface by now.
#[test]
fn the_new_endpoint_joins_the_group_of_the_old_one() {
    let mut table = [None; MAX_CONTROL_GROUPS];
    table[0] = Some(ControlGroup {
        data_group: at(95, 4001),
        interface: None,
        control_group: at(96, 4002),
    });
    let (mut driver, device) = scripted(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: table,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    });
    let _ = driver
        .add_network_subscription(STREAM, &grouped(None, None))
        .unwrap();
    let old = wait_control(&mut driver, STREAM, 0, None);
    let named = grouped(Some(at(97, 4003)), None);
    let _ = driver.add_network_subscription(STREAM + 1, &named).unwrap();
    assert_eq!(driver.network_control_groups_in_use(), 2);

    fail_for_good(&mut driver, &device, old);
    let new = wait_control(&mut driver, STREAM, 0, Some(old));
    let address = driver.net.as_ref().unwrap().endpoints.local_address(new);
    assert_eq!(address.unwrap().port(), 4002);
}

/// Lets a held agent go on, also when the test fails: its thread is joined when
/// the driver is dropped.
struct Release(Arc<AtomicU8>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(BLOCK_RELEASED, Ordering::Release);
    }
}

/// The new endpoint took the last room in the receiver's ring, so the receiver
/// is told of it later. It is not opened a second time meanwhile.
#[test]
fn a_full_ring_does_not_open_a_second_endpoint() {
    const ROOM: usize = 8;
    let agents = AgentConfig {
        command_capacity: ROOM,
        ..AgentConfig::default()
    };
    let (mut driver, device) = scripted(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Dedicated,
            agents,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    });
    let handle = driver.add_network_subscription(STREAM, &plain()).unwrap();
    let old = wait_control(&mut driver, STREAM, 0, None);
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    // The receiver has taken what the failure posted.
    run_for(&mut driver, Duration::from_millis(20));
    let gate = Arc::new(AtomicU8::new(BLOCK_ARMED));
    let held = Release(Arc::clone(&gate));
    let receiver = &driver.net.as_ref().unwrap().links().receiver;
    receiver
        .post(|_reply| AgentCommand::Block(Arc::clone(&gate)))
        .unwrap();
    while gate.load(Ordering::Acquire) != BLOCK_ENTERED {
        std::thread::yield_now();
    }
    for token in 1..ROOM {
        receiver.ping(token as u64).unwrap();
    }

    device.lock().unwrap().busy = None;
    let mut new = None;
    pump(&mut [&mut driver], |drivers| {
        new = control_of(&*drivers[0], STREAM, 0);
        new.is_some()
    });
    let receiver = &driver.net.as_ref().unwrap().links().receiver;
    assert_eq!(
        receiver.ping(0),
        Err(AgentError::Busy(AgentKind::Receiver)),
        "the ring is full"
    );
    let open = driver.net.as_ref().unwrap().endpoints.len();
    run_for(&mut driver, Duration::from_millis(50));
    assert_eq!(control_of(&driver, STREAM, 0), new);
    assert_eq!(driver.net.as_ref().unwrap().endpoints.len(), open);
    assert!(driver.net.as_ref().unwrap().control_reopening(STREAM));

    drop(held);
    pump(&mut [&mut driver], |drivers| {
        !drivers[0].net.as_ref().unwrap().control_reopening(STREAM)
    });
    assert_eq!(
        wait_control(&mut driver, STREAM, 0, Some(old)),
        new.unwrap()
    );
    // It was taken once, so it goes with the subscription.
    assert!(driver.remove_network_subscription(handle).unwrap());
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
}

/// Each path of a subscription has its own control endpoint, and only the one
/// that failed is replaced.
#[cfg(target_os = "linux")]
#[test]
fn the_control_endpoint_of_a_later_path_is_replaced() {
    let mut backend = OsLocal::os();
    backend.isolates = true;
    let device = Arc::clone(&backend.device);
    let mut driver = over(backend, config(ThreadingMode::Shared)).unwrap();
    let paths = UdpConfig {
        destination: Destination::Multicast {
            group: at(95, free_port()),
            ttl: Some(0),
        },
        interface: None,
        paths: vec![
            Interface::Address(LOOPBACK),
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        ],
        nak_control: vec![at(96, free_port()), at(97, free_port())],
        ..channel(ANY_PORT, true)
    };
    let added = driver.add_network_subscription(STREAM, &paths);
    if added.is_err() || driver.network_path_counters() != (0, 0) {
        crate::test_ports::skipped("host", format!("no second path to a group: {added:?}"));
        return;
    }
    let first = wait_control(&mut driver, STREAM, 0, None);
    let later = wait_control(&mut driver, STREAM, 1, None);
    let held = driver.network_held_endpoints();
    fail_for_good(&mut driver, &device, later);
    let new = wait_control(&mut driver, STREAM, 1, Some(later));
    assert_ne!(new, first);
    assert_eq!(control_of(&driver, STREAM, 0), Some(first));
    assert_eq!(driver.network_held_endpoints(), held);
}

/// What the receivers of a group lose and get back, on images that exist all
/// the time. While the control endpoints of B and C are gone, a loss of B is
/// repaired by the NAK to the publisher, and no copy is sent. Once they are
/// back, the copies of B leave and C gets them.
#[cfg(target_os = "linux")]
#[test]
fn nak_copies_reach_the_group_again_after_its_endpoints_failed() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let channel = UdpConfig {
        destination: Destination::Multicast {
            group: at(98, free_port()),
            ttl: None,
        },
        nak_control: vec![at(99, free_port())],
        ..channel(ANY_PORT, true)
    };
    let open = || {
        let backend = OsLocal::os();
        let device = Arc::clone(&backend.device);
        (
            over(backend, config(ThreadingMode::Shared)).unwrap(),
            device,
        )
    };
    let ((mut a, _), (mut b, of_b), (mut c, of_c)) = (open(), open(), open());
    for subscriber in [&mut b, &mut c] {
        let _ = subscriber
            .add_network_subscription(STREAM, &channel)
            .unwrap();
    }
    let publication = a
        .add_network_publication(aggregate(STREAM, 3, 1), &channel)
        .unwrap();
    let mut image = None;
    pump(&mut [&mut a, &mut b, &mut c], |drivers| {
        image = drivers[1].network_image(STREAM, 3);
        image.is_some() && drivers[2].network_image(STREAM, 3).is_some()
    });
    let mut reader = b
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let counters = |driver: &LocalDriver| driver.net.as_ref().unwrap().receiver_counters().unwrap();

    let mut failed = Vec::new();
    for (driver, device) in [(&mut b, &of_b), (&mut c, &of_c)] {
        let old = wait_control(driver, STREAM, 0, None);
        fail_for_good(driver, device, old);
        device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
        failed.push(old);
    }
    // The receiver of each takes the news.
    for driver in [&mut b, &mut c] {
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
    }
    let before = counters(&b);
    shared(&mut b).receiver.drop_data(&[1]);
    let (mut sent, mut seen) = (0, 0);
    pump(&mut [&mut a, &mut b, &mut c], |_| {
        while sent < 16
            && matches!(
                lane.offer(&[7u8; 1000]).unwrap(),
                OfferOutcome::Accepted { .. }
            )
        {
            sent += 1;
        }
        let _ = reader.poll(|_, _, _| seen += 1, BUDGET);
        seen == 16
    });
    let after = counters(&b);
    assert!(after.naks > before.naks, "{after:?}");
    assert_eq!(after.group_nak_copies, before.group_nak_copies);
    assert_eq!(a.net.as_ref().unwrap().endpoints_failed(), 0);

    for (driver, device, old) in [(&mut b, &of_b, failed[0]), (&mut c, &of_c, failed[1])] {
        device.lock().unwrap().busy = None;
        let _ = wait_control(driver, STREAM, 0, Some(old));
        for _ in 0..3 {
            let _ = driver.do_work().unwrap();
        }
    }
    let heard = counters(&c).group_naks;
    shared(&mut b).receiver.drop_data(&[1]);
    shared(&mut a).sender.ignore_naks();
    let mut sent = 0;
    pump(&mut [&mut a, &mut b, &mut c], |drivers| {
        while sent < 8
            && matches!(
                lane.offer(&[7u8; 1000]).unwrap(),
                OfferOutcome::Accepted { .. }
            )
        {
            sent += 1;
        }
        let _ = reader.poll(|_, _, _| {}, BUDGET);
        counters(&*drivers[1]).group_nak_copies > after.group_nak_copies
            && counters(&*drivers[2]).group_naks > heard
    });
}
