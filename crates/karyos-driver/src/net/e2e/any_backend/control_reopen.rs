// SPDX-License-Identifier: Apache-2.0

//! A multicast subscription whose NAK control group endpoint failed for good
//! gets another one (karyos#1695): when, how often it is tried, what the
//! receiver does meanwhile and what is left when the subscription goes. The
//! failure is a reopen that the backend refuses, as a reset can meet it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};

use super::*;
use crate::agents::endpoints::EndpointError;
use crate::agents::{AgentError, BLOCK_ARMED, BLOCK_ENTERED, BLOCK_RELEASED};
use crate::net::{ControlGroup, FailedEndpoint, MAX_CONTROL_GROUPS, NetworkSubscription};

pub(super) type Scripted = EmbeddedDriver<HeapTerms, Local>;
pub(super) type Knobs = Arc<Mutex<Device>>;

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
    scripted_on(Local::new(), config)
}

pub(super) fn scripted_on(backend: Local, config: DriverConfig) -> (Scripted, Knobs) {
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
pub(super) fn control_of<B: Backend>(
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
pub(super) fn fail_for_good<B: Backend>(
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
pub(super) fn run_for<B: Backend>(driver: &mut EmbeddedDriver<HeapTerms, B>, time: Duration) {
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

/// A new endpoint that fails while the receiver is still to be told of it goes on
/// from the pause it had, that of the SOLICITs as that of a control group. The
/// notice of the one that is gone is not sent.
#[test]
fn an_endpoint_that_fails_before_its_notice_keeps_the_pause() {
    for solicit in [true, false] {
        let mut channel = plain();
        channel.interface = Some(Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let (mut driver, _device) = scripted(config(ThreadingMode::Shared));
        let _ = driver.add_network_subscription(STREAM, &channel).unwrap();
        let _ = wait_control(&mut driver, STREAM, 0, None);
        let net = driver.net.as_mut().unwrap();
        let entry = &mut net.subscriptions[0];
        let held = if solicit {
            entry.solicit
        } else {
            entry.control
        };
        let endpoint = held.unwrap();
        let reopen = if solicit {
            &mut entry.solicit_reopen
        } else {
            &mut entry.control_reopens[0].reopen
        };
        // It was opened after the first pause, and the ring had no room since.
        reopen.failed(0);
        assert_eq!(reopen.news(held), Some(held));
        let row = *net
            .send_endpoints
            .iter()
            .find(|row| row.endpoint == endpoint)
            .unwrap();
        net.failed_endpoints.push(FailedEndpoint {
            endpoint,
            error: EndpointError::Unknown(endpoint),
            held: Some((row.local, row.users)),
            joined: row.groups.joined().map(|group| (row.bind, group)),
            replaced: false,
        });
        net.note_failed_controls(10_000_000);
        let entry = &net.subscriptions[0];
        let (held, reopen) = if solicit {
            (entry.solicit, entry.solicit_reopen)
        } else {
            (entry.control, entry.control_reopens[0].reopen)
        };
        assert_eq!(held, None, "{solicit}");
        assert_eq!(reopen.news(None), Some(None), "{solicit}");
        assert!(!reopen.due(29_999_999, None), "{solicit}: {reopen:?}");
        assert!(reopen.due(30_000_000, None), "{solicit}: {reopen:?}");
    }
}

/// Each path of a subscription has its own control endpoint, and only the one
/// that failed is replaced. The test gives the paths to the network itself and
/// names their interfaces, so nothing of it depends on the host.
#[test]
fn the_control_endpoint_of_a_later_path_is_replaced() {
    let on = |last: u8| Ipv4Addr::new(10, 77, 0, last);
    let mut table = [None; MAX_CONTROL_GROUPS];
    for (slot, last) in table.iter_mut().zip([1, 2]) {
        *slot = Some(ControlGroup {
            data_group: at(95, 4001),
            interface: Some(IpAddr::V4(on(last))),
            control_group: at(96, 4001 + u16::from(last)),
        });
    }
    let mut backend = Local::new();
    backend.isolates = true;
    let device = Arc::clone(&backend.device);
    device.lock().unwrap().interfaces = vec![(IpAddr::V4(on(1)), 1), (IpAddr::V4(on(2)), 2)];
    let config = DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            nak_control_groups: table,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    };
    let mut driver =
        EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), backend).unwrap();
    let path = |last| {
        let group = MulticastConfig::new(at(95, 0).ip(), InterfaceSel::Address(on(last)));
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4001),
            Some(group),
        )
    };
    let options = (None, None, None, None, 1);
    let net = driver.net.as_mut().unwrap();
    let _ = net
        .add_subscription(
            STREAM,
            path(1),
            &[path(2)],
            65_536,
            (true, false, false),
            options,
            None,
        )
        .unwrap();
    assert_eq!(driver.network_path_counters(), (0, 0));

    let first = wait_control(&mut driver, STREAM, 0, None);
    let later = wait_control(&mut driver, STREAM, 1, None);
    assert_ne!(first, later);
    let held = driver.network_held_endpoints();
    fail_for_good(&mut driver, &device, later);
    let new = wait_control(&mut driver, STREAM, 1, Some(later));
    assert_ne!(new, first);
    assert_eq!(control_of(&driver, STREAM, 0), Some(first));
    assert_eq!(driver.network_held_endpoints(), held);
}

/// A driver whose sends to groups do not loop back: its control group endpoints
/// are configured as its data endpoints are.
fn without_loopback(threading: ThreadingMode) -> DriverConfig {
    DriverConfig {
        network: Some(NetworkConfig {
            threading,
            multicast_loopback: false,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    }
}

/// A subscription to the data of a group that is another one's control group.
fn data_of_the_control_group() -> UdpConfig {
    let mut data = grouped(None, None);
    data.destination = Destination::Multicast {
        group: at(96, 4002),
        ttl: None,
    };
    data
}

/// A control group endpoint is never a data endpoint, whichever is opened first
/// and also when it is opened again: the receiver reads only NAKs from it.
#[test]
fn a_control_group_never_shares_a_data_endpoint() {
    for data_first in [true, false] {
        let (mut driver, device) = scripted(without_loopback(ThreadingMode::Shared));
        let data = data_of_the_control_group();
        let mut arrival = None;
        if data_first {
            arrival = Some(driver.add_network_subscription(STREAM + 1, &data).unwrap());
        }
        let _ = driver.add_network_subscription(STREAM, &plain()).unwrap();
        let old = wait_control(&mut driver, STREAM, 0, None);
        if arrival.is_none() {
            fail_for_good(&mut driver, &device, old);
            arrival = Some(driver.add_network_subscription(STREAM + 1, &data).unwrap());
        }
        let arrival = arrival.unwrap().endpoint();
        assert_ne!(old, arrival, "{data_first}");
        let new = if data_first {
            fail_for_good(&mut driver, &device, old);
            wait_control(&mut driver, STREAM, 0, Some(old))
        } else {
            wait_control(&mut driver, STREAM, 0, Some(old))
        };
        assert_ne!(new, arrival, "{data_first}");
    }
}

/// The same over the sockets of the system: the data arrives while the control
/// group endpoint is there, before it failed and after.
#[cfg(target_os = "linux")]
#[test]
fn the_data_of_a_group_arrives_beside_a_control_group_endpoint() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for data_first in [true, false] {
        let (one, both) = (at(101, free_port()), at(102, free_port()));
        let to = |group, nak_control| UdpConfig {
            destination: Destination::Multicast { group, ttl: None },
            nak_control,
            ..channel(ANY_PORT, true)
        };
        let (repaired, data) = (to(one, vec![both]), to(both, Vec::new()));
        let mut a = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
        let backend = OsLocal::os();
        let device = Arc::clone(&backend.device);
        let mut b = over(backend, without_loopback(ThreadingMode::Shared)).unwrap();
        if data_first {
            let _ = b.add_network_subscription(STREAM + 1, &data).unwrap();
        }
        let _ = b.add_network_subscription(STREAM, &repaired).unwrap();
        let old = wait_control(&mut b, STREAM, 0, None);
        if !data_first {
            fail_for_good(&mut b, &device, old);
            let _ = b.add_network_subscription(STREAM + 1, &data).unwrap();
            let _ = wait_control(&mut b, STREAM, 0, Some(old));
        }
        let publication = a
            .add_network_publication(aggregate(STREAM + 1, 3, 1), &data)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(STREAM + 1, 3);
            image.is_some()
        });
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..64);
        if data_first {
            fail_for_good(&mut b, &device, old);
            let _ = wait_control(&mut b, STREAM, 0, Some(old));
            exchange_on(&mut a, &mut b, &mut lane, &mut reader, 64..128);
        }
    }
}

/// A control group endpoint is bound to its group, at the first open, after a
/// reset and when it is replaced. For an add on its port it counts as one at the
/// unspecified address, while it is reset and just after it closed.
#[cfg(target_os = "linux")]
#[test]
fn a_control_group_endpoint_is_bound_to_its_group() {
    let (mut driver, _, handle, old) = subscribed(ThreadingMode::Shared);
    let port = SocketAddr::from(([0, 0, 0, 0], 4002));
    driver.net.as_mut().unwrap().set_clock(|| 1);
    let bound = |driver: &Scripted, endpoint| {
        let endpoints = &driver.net.as_ref().unwrap().endpoints;
        endpoints.local_address(endpoint)
    };
    assert_eq!(bound(&driver, old), Some(at(96, 4002)));

    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, old).unwrap();
    assert!(endpoints.reserved(port, None));
    let _ = wait_control(&mut driver, STREAM, 0, None);
    assert_eq!(bound(&driver, old), Some(at(96, 4002)));
    assert!(!driver.net.as_ref().unwrap().endpoints.reserved(port, None));

    assert!(!driver.net.as_ref().unwrap().endpoints.vacated(port, 1));
    assert!(driver.remove_network_subscription(handle).unwrap());
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    assert!(driver.net.as_ref().unwrap().endpoints.vacated(port, 1));

    let (mut driver, device, _handle, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    let new = wait_control(&mut driver, STREAM, 0, Some(old));
    assert_eq!(bound(&driver, new), Some(at(96, 4002)));
}

/// A backend that binds to no group address gets the unspecified one, at the
/// first open and at a replacement. Neither is a failed join.
#[cfg(target_os = "linux")]
#[test]
fn a_backend_that_binds_to_no_group_keeps_its_control_groups() {
    let (mut driver, device) = scripted(config(ThreadingMode::Shared));
    device.lock().unwrap().no_group_bind = true;
    let _ = driver.add_network_subscription(STREAM, &plain()).unwrap();
    let old = wait_control(&mut driver, STREAM, 0, None);
    fail_for_good(&mut driver, &device, old);
    let new = wait_control(&mut driver, STREAM, 0, Some(old));
    let address = driver.net.as_ref().unwrap().endpoints.local_address(new);
    assert_eq!(address, Some(SocketAddr::from(([0, 0, 0, 0], 4002))));
    assert_eq!(driver.network_control_join_failures(), 0);
}

/// The replies of a publisher to an image reach it on a port that a control
/// group endpoint has too, that of its own subscription or of another one, at
/// the first open and after the endpoint was replaced. Linux gives a unicast
/// datagram to only one socket of a port. Without the reply that a hole is gone
/// for good the image would ask for it for ever and never close.
#[cfg(target_os = "linux")]
#[test]
fn unicast_replies_reach_an_image_beside_a_control_group_endpoint() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let to = |group, nak_control| UdpConfig {
        destination: Destination::Multicast { group, ttl: None },
        nak_control,
        ..channel(ANY_PORT, true)
    };
    for (own, replaced) in [(true, false), (true, true), (false, false), (false, true)] {
        let case = format!("own {own}, replaced {replaced}");
        let port = free_port();
        let (group, control) = (at(103, port), at(104, port));
        let mut a = over(OsLocal::os(), config(ThreadingMode::Shared)).unwrap();
        let backend = OsLocal::os();
        let device = Arc::clone(&backend.device);
        let mut b = over(backend, config(ThreadingMode::Shared)).unwrap();
        let (holder, data) = if own {
            (STREAM, to(group, vec![control]))
        } else {
            let other = to(at(105, free_port()), vec![control]);
            let _ = b.add_network_subscription(STREAM + 1, &other).unwrap();
            (STREAM + 1, to(group, Vec::new()))
        };
        let _ = b.add_network_subscription(STREAM, &data).unwrap();
        let old = wait_control(&mut b, holder, 0, None);
        if replaced {
            fail_for_good(&mut b, &device, old);
            let _ = wait_control(&mut b, holder, 0, Some(old));
        }
        let small = UdpConfig {
            retransmit_window: Some(4096),
            ..to(group, Vec::new())
        };
        let publication = a
            .add_network_publication(aggregate(STREAM, 3, 1), &small)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(STREAM, 3);
            image.is_some()
        });
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        exchange_on(&mut a, &mut b, &mut lane, &mut reader, 0..8);
        let counters =
            |driver: &LocalDriver| driver.net.as_ref().unwrap().receiver_counters().unwrap();
        // A round trip is measured by a unicast reply too.
        let begin = Instant::now();
        while counters(&b).rttm_samples == 0 {
            assert!(
                begin.elapsed() < Duration::from_secs(20),
                "{case}: no round trip was measured: {:?}",
                counters(&b)
            );
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }

        // The publisher goes past what it keeps, and only then hears the NAKs.
        shared(&mut a).sender.ignore_naks();
        shared(&mut b).receiver.drop_data(&[1]);
        let mut sent = 0;
        pump(&mut [&mut a, &mut b], |_| {
            if matches!(
                lane.offer(&[7u8; 1000]).unwrap(),
                OfferOutcome::Accepted { .. }
            ) {
                sent += 1;
            }
            sent == 32
        });
        run_for(&mut a, Duration::from_millis(5));
        shared(&mut a).sender.heed_naks();
        let begin = Instant::now();
        while counters(&b).images_closed_unrecoverable == 0 {
            assert!(
                begin.elapsed() < Duration::from_secs(20),
                "{case}: no reply came: {:?}",
                counters(&b)
            );
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        assert_eq!(counters(&b).group_nak_not_nak, 0, "{case}");
    }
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
