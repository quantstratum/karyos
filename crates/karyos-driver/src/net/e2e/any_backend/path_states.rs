// SPDX-License-Identifier: Apache-2.0

//! What the operator reads of the declared paths of a subscription (ADR-0158 decision 8):
//! their states, the gauges and the records.

use karyos_io::backend::{CapabilityState, Reason, SendError};
use karyos_sys::alloc_count::count_allocations;

use super::control_reopen::{FAULT, Knobs, Scripted, fail_for_good, run_for, scripted_on};
use super::path_sockets::{driver_with_room, unnamed};
use super::refused_paths::{add, group, on, path, path_to};
use super::*;
use crate::agents::EndpointId;
use crate::agents::path_health::{Fault, Heard, Replies};
use crate::capabilities::{PATHS_IN_FALLBACK_LABEL, PATHS_WITHOUT_REPLIES_LABEL};
use crate::diagnostics::ErrorCode;
use crate::net::path_table::{PathStage, Port, ROWS, Sends};
use crate::net::{
    ControlSendFailures, LaterRoute, MissingPath, NetworkPathState, NoPathSocket, PathAway,
    PathChange, PathControls,
};
use crate::net::{NetworkSubscription, RecordText};

const STREAM: i32 = 10;

/// Subscribes to `first` and `later`, runs the driver and reads the states.
fn states_of(
    driver: &mut Scripted,
    first: LaterRoute,
    later: &[LaterRoute],
) -> Vec<NetworkPathState> {
    let handle = add(driver, STREAM, (first, later), false, 1).unwrap();
    run_for(driver, Duration::from_millis(5));
    driver.network_path_states(&handle)
}

fn controls(states: &[NetworkPathState]) -> Vec<PathControls> {
    states.iter().map(|state| state.controls).collect()
}

/// The gauges of the paths in a fallback and of those without replies.
fn gauges(driver: &Scripted) -> [u64; 2] {
    [PATHS_IN_FALLBACK_LABEL, PATHS_WITHOUT_REPLIES_LABEL].map(|label| cells(driver, label)[0].0)
}

/// The records of paths that entered or left a fallback: the last part of the key, and
/// the message.
fn fallbacks(driver: &Scripted) -> Vec<(u64, String)> {
    records(driver)
        .into_iter()
        .filter(|(code, ..)| *code == ErrorCode::PathControlFallback as u32)
        .map(|(_, key, message)| (key[1], message))
        .collect()
}

/// A path with a socket on its interface is in no fallback, and its state has its place
/// and address. A channel that declares no paths has no states.
#[test]
fn a_path_on_its_interface_is_in_no_fallback() {
    let (mut driver, _device) = driver_with_room(16);
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let expected = [PathControls::Interface(1), PathControls::Interface(2)];
    assert_eq!(controls(&states), expected);
    for (place, state) in states.iter().enumerate() {
        assert_eq!((state.path, state.address), (place, on([1, 2][place])));
        assert!(!state.in_fallback() && !state.recovering && !state.without_replies);
        assert_eq!((state.last_reply_ns, state.unanswered), (None, 0));
        assert_eq!(state.failures, ControlSendFailures::default());
    }
    let plain = path_to(group(97, 4005), 3);
    let alone = add(&mut driver, STREAM + 1, (plain, &[]), false, 1).unwrap();
    assert_eq!(driver.network_path_states(&alone), []);
    run_for(&mut driver, Duration::from_millis(120));
    assert_eq!(gauges(&driver), [0, 0]);
    assert_eq!(fallbacks(&driver), []);
}

/// Without a device binding each path says so, and why, for as long as it lasts. The
/// record comes at the add.
#[test]
fn a_path_with_its_address_alone_says_why() {
    let mut backend = Local::new();
    backend.isolates = true;
    let state = CapabilityState::Fallback(Reason::Denied { errno: 1 });
    backend.binding = Some(state);
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2)];
    let (mut driver, _device) = scripted_on(backend, config(ThreadingMode::Shared));
    let states = states_of(&mut driver, path(1), &[path(2)]);
    assert_eq!(controls(&states), [PathControls::Address(state); 2]);
    assert!(states.iter().all(NetworkPathState::in_fallback));
    assert_eq!(gauges(&driver), [2, 0]);
    let records = fallbacks(&driver);
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!([records[0].0, records[1].0], [1, 3]);
    assert!(records[0].1.contains("10.77.0.1"), "{records:?}");
    assert!(records[0].1.contains("address alone"), "{records:?}");
}

/// A path that sends from its receive endpoint has the reason. When it gets a socket the
/// gauge goes down, and a record says so.
#[test]
fn a_path_that_leaves_its_fallback_is_recorded() {
    let (mut driver, _device) = driver_with_room(4);
    let other = path_to(group(97, 4005), 3);
    let leaves = add(&mut driver, STREAM + 1, (other, &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let full = PathControls::ReceiveEndpoint(NoPathSocket::TableFull);
    assert_eq!(controls(&states), [full; 2]);
    assert_eq!(gauges(&driver), [2, 0]);
    let entered = fallbacks(&driver);
    assert_eq!(entered.len(), 2, "{entered:?}");
    assert!(entered[0].1.contains("no place"), "{entered:?}");

    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    pump(&mut [&mut driver], |drivers| gauges(&*drivers[0]) == [0, 0]);
    let left: Vec<u64> = fallbacks(&driver)[2..]
        .iter()
        .map(|(key, _)| *key)
        .collect();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.contains(&0) && left.contains(&2), "{left:?}");
}

/// Each reason to have no socket is told apart. A driver that is configured without
/// control endpoints is in no fallback: its operator asked for it.
#[test]
fn each_reason_for_no_socket_has_its_name() {
    let (mut driver, device) = driver_with_room(16);
    let net = driver.net.as_mut().unwrap();
    for last in [1, 2] {
        let (bind, config) = path(last);
        let _ = net.hold_endpoint(bind, config).unwrap();
    }
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let refused = NoPathSocket::Refused { errno: Some(5) };
    let expected = PathControls::ReceiveEndpoint(refused);
    assert_eq!(controls(&states), [expected; 2]);

    let (mut driver, device) = driver_with_room(16);
    let (bind, config_of) = path(1);
    let _ = driver.net.as_mut().unwrap().hold_endpoint(bind, config_of);
    device.lock().unwrap().interfaces = vec![(on(1), 7), (on(2), 2)];
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let elsewhere = PathControls::ReceiveEndpoint(NoPathSocket::OtherInterface);
    assert_eq!(controls(&states), [elsewhere, PathControls::Interface(2)]);

    let mut backend = Local::new();
    backend.isolates = true;
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2)];
    let mut off = config(ThreadingMode::Shared);
    off.network.as_mut().unwrap().control_endpoint = false;
    let (mut driver, _device) = scripted_on(backend, off);
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let disabled = PathControls::ReceiveEndpoint(NoPathSocket::Disabled);
    assert_eq!(controls(&states), [disabled; 2]);
    assert_eq!(gauges(&driver), [0, 0]);
}

/// A path that is not there is shown with the reason.
#[test]
fn a_missing_path_is_shown_with_its_reason() {
    let missing = |(mut driver, _device): (Scripted, Knobs), later: LaterRoute| {
        controls(&states_of(&mut driver, path(1), &[later]))[1]
    };
    for (driver, later, reason) in [
        (driver_with_room(1), path(2), MissingPath::TableFull),
        (
            driver_with_room(16),
            unnamed(),
            MissingPath::UnknownInterface,
        ),
        (driver_with_room(16), path(1), MissingPath::NotApart),
    ] {
        let expected = PathControls::Missing(reason);
        assert_eq!(missing(driver, later), expected, "{reason:?}");
    }

    let (mut driver, device) = driver_with_room(16);
    let leaves = add(&mut driver, STREAM + 1, (path(2), &[]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Retire, Ok(())));
    assert_eq!(driver.remove_network_subscription(leaves), Ok(true));
    run_for(&mut driver, Duration::from_millis(5));
    let states = states_of(&mut driver, path(1), &[path(2)]);
    let waits = PathControls::Missing(MissingPath::Waits);
    assert_eq!(controls(&states), [PathControls::Interface(1), waits]);
}

/// A socket that is opened again is shown as recovering, and only for its path. Looking
/// at the states allocates nothing.
#[test]
fn a_recovery_is_shown_for_its_path() {
    let (mut driver, device) = driver_with_room(16);
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let net = driver.net.as_ref().unwrap();
    let old = net.subscriptions[0].sockets[0].endpoint.unwrap();
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    run_for(&mut driver, Duration::from_millis(5));
    let recovering = |driver: &Scripted| -> Vec<bool> {
        let states = driver.network_path_states(&handle);
        states.iter().map(|state| state.recovering).collect()
    };
    assert_eq!(recovering(&driver), [true, false]);
    let net = driver.net.as_mut().unwrap();
    let (looked, allocations) = count_allocations(|| {
        let looked = net.watch_path_states(u64::MAX, |change| panic!("{change:?}"));
        looked.is_some()
    });
    assert_eq!((looked, allocations), (true, 0));
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        recovering(&*drivers[0]) == [false, false]
    });
}

/// The controls that the socket of a path could not send are counted for that path.
#[test]
fn a_failed_send_is_shown_for_its_path() {
    let (mut driver, _device) = driver_with_room(16);
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let net = driver.net.as_ref().unwrap();
    let own = net.subscriptions[0].sockets[1].endpoint.unwrap();
    let unreachable = SendError::Unreachable { errno: 101 };
    let faults = &net.links.send_faults;
    faults.note(own, Fault::Send(unreachable), |_| true);
    let states = driver.network_path_states(&handle);
    let expected = ControlSendFailures {
        unreachable: 1,
        last_errno: Some(101),
        ..ControlSendFailures::default()
    };
    let none = ControlSendFailures::default();
    assert_eq!([states[0].failures, states[1].failures], [none, expected]);
}

/// A socket that was never bound to an interface fails for good. While it is opened again
/// its path does not count as back on its interface.
#[test]
fn a_recovery_does_not_end_a_fallback() {
    let mut backend = Local::new();
    backend.isolates = true;
    backend.binding = Some(CapabilityState::Fallback(Reason::Denied { errno: 1 }));
    backend.device.lock().unwrap().interfaces = vec![(on(1), 1), (on(2), 2)];
    let (mut driver, device) = scripted_on(backend, config(ThreadingMode::Shared));
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(gauges(&driver), [2, 0]);
    let net = driver.net.as_ref().unwrap();
    let old = net.subscriptions[0].sockets[0].endpoint.unwrap();
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    run_for(&mut driver, Duration::from_millis(250));
    let state = driver.network_path_states(&handle)[0];
    assert!(state.recovering);
    let bound = matches!(state.controls, PathControls::Interface(_));
    assert!(!bound, "{state:?}");
    assert_eq!(gauges(&driver), [2, 0]);
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        !drivers[0].network_path_states(&handle)[0].recovering
    });
    run_for(&mut driver, Duration::from_millis(120));
    assert_eq!(gauges(&driver), [2, 0]);
    assert_eq!(fallbacks(&driver).len(), 2, "{:?}", fallbacks(&driver));
}

/// The record of a path that enters or leaves a state allocates nothing either.
#[test]
fn a_change_of_a_state_allocates_nothing() {
    let (mut driver, _device) = driver_with_room(2);
    let _ = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    let ((), allocations) = count_allocations(|| driver.watch_path_states());
    assert_eq!(fallbacks(&driver).len(), 2, "both entered");
    assert_eq!(allocations, 0);
}

/// A path without an address moves to an interface that has none for it. It ends and
/// waits, and is no path that sends from its receive endpoint. It goes on when the
/// interface has an address.
#[test]
fn a_path_waits_for_an_address_after_a_move() {
    let (mut driver, device) = driver_with_room(16);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    device.lock().unwrap().interfaces.push((any, 9));
    let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let of = |driver: &Scripted| controls(&driver.network_path_states(&handle));
    let other = PathControls::Interface(2);
    assert_eq!(of(&driver), [PathControls::Interface(9), other]);
    let mut held = device.lock().unwrap();
    held.interfaces = vec![(on(2), 2), (any, 8)];
    held.bare = Some(8);
    drop(held);
    let receive = driver.net.as_ref().unwrap().subscriptions[0].endpoint;
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    let waits = PathControls::Waits(NoPathSocket::NoAddress { interface: 8 });
    pump(&mut [&mut driver], |drivers| {
        of(&*drivers[0]) == [waits, other]
    });
    run_for(&mut driver, Duration::from_millis(150));
    assert_eq!(of(&driver), [waits, other]);
    assert_eq!(gauges(&driver), [1, 0]);
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert!(role.waits_for_control((receive, STREAM)));

    // Refused for another reason it does as every path: the receive endpoint serves.
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let refused = NoPathSocket::Refused { errno: Some(5) };
    let on_receive = PathControls::ReceiveEndpoint(refused);
    pump(&mut [&mut driver], |drivers| {
        of(&*drivers[0]) == [on_receive, other]
    });
    run_for(&mut driver, Duration::from_millis(5));
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert!(!role.waits_for_control((receive, STREAM)));
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        of(&*drivers[0]) == [waits, other]
    });

    device.lock().unwrap().bare = None;
    let back = [PathControls::Interface(8), other];
    pump(&mut [&mut driver], |drivers| of(&*drivers[0]) == back);
    run_for(&mut driver, Duration::from_millis(150));
    assert_eq!(gauges(&driver), [0, 0]);
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert!(!role.waits_for_control((receive, STREAM)));
}

/// A path whose interface is gone is shown as such, counted and recorded.
#[test]
fn a_path_without_its_interface_is_shown() {
    let (mut driver, device) = driver_with_room(16);
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let gone = OpenError::Os {
        operation: "setsockopt IP_ADD_MEMBERSHIP",
        errno: 19,
    };
    device.lock().unwrap().busy = Some((Call::Reopen, Err(gone)));
    let receive = driver.net.as_ref().unwrap().subscriptions[0].endpoint;
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    run_for(&mut driver, Duration::from_millis(150));
    let states = driver.network_path_states(&handle);
    let away = PathControls::Away(PathAway::InterfaceGone);
    assert_eq!(controls(&states), [away, PathControls::Interface(2)]);
    assert_eq!(gauges(&driver), [1, 0]);
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| gauges(&*drivers[0]) == [0, 0]);
    let keys: Vec<u64> = fallbacks(&driver).iter().map(|(key, _)| *key).collect();
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert!(keys.contains(&0) && keys.contains(&1), "{keys:?}");
}

/// No interface has the address of a path for a time. Nothing is reset: the path shows it,
/// is counted and recorded, and goes on with its sockets when the address is back. A reset
/// of its receive endpoint, which needs the address, ends the state at once.
#[test]
fn a_path_whose_address_no_interface_has_is_shown() {
    let (mut driver, device) = driver_with_room(16);
    device.lock().unwrap().tells = true;
    let handle = add(&mut driver, STREAM, (path(1), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let of = |driver: &Scripted| controls(&driver.network_path_states(&handle));
    let bound = [PathControls::Interface(1), PathControls::Interface(2)];
    assert_eq!(of(&driver), bound);
    let entry = &driver.net.as_ref().unwrap().subscriptions[0];
    let (receive, sockets) = (entry.endpoint, entry.sockets.map(|socket| socket.endpoint));
    let there = device.lock().unwrap().interfaces.clone();
    let mut without = there.clone();
    without.retain(|(address, _)| *address != on(1));
    // The interface is still there, with another address.
    without.push((on(8), 1));

    for reset in [false, true] {
        let epoch = driver.net.as_ref().unwrap().endpoints.epoch(receive);
        device.lock().unwrap().interfaces = without.clone();
        let shown = [PathControls::NoAddress, bound[1]];
        pump(&mut [&mut driver], |drivers| {
            of(&*drivers[0]) == shown && gauges(&*drivers[0]) == [1, 0]
        });
        let (_, record) = fallbacks(&driver).pop().unwrap();
        assert!(record.contains("no interface has an address"), "{record}");
        // The backend does not know for a while: it stays.
        device.lock().unwrap().tells = false;
        run_for(&mut driver, Duration::from_millis(1_200));
        assert_eq!(of(&driver), shown);
        let net = driver.net.as_mut().unwrap();
        assert_eq!(net.endpoints.epoch(receive), epoch, "it was reset");
        let now = net.subscriptions[0].sockets.map(|socket| socket.endpoint);
        assert_eq!(now, sockets);

        device.lock().unwrap().interfaces = there.clone();
        if reset {
            // Nothing is asked: the reset alone says it.
            let (endpoints, links) = net.endpoints_mut();
            endpoints.reset(links, receive).unwrap();
        } else {
            device.lock().unwrap().tells = true;
        }
        pump(&mut [&mut driver], |drivers| {
            of(&*drivers[0]) == bound && gauges(&*drivers[0]) == [0, 0]
        });
        device.lock().unwrap().tells = true;
    }
}

/// The text of a record is cut at its bound, between two characters.
#[test]
fn a_long_record_is_cut() {
    let long = format!("a{}", "é".repeat(600));
    let text = RecordText::of(&long);
    assert_eq!(text.as_str().len(), 191);
    assert!(long.starts_with(text.as_str()));
    assert_eq!(RecordText::of("short").as_str(), "short");
}

/// The socket of a path is lost for good. While none can be opened the path sends from
/// its receive endpoint, and is shown so. One that names no address, on an interface that
/// has none, goes on waiting.
#[test]
fn a_path_whose_socket_is_lost_uses_its_receive_endpoint() {
    let no_address = OpenError::InvalidConfig {
        field: "device",
        value: 9,
    };
    for (refusal, waits) in [(FAULT, false), (no_address, true)] {
        let (mut driver, device) = path_with_short_liveness();
        let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
        run_for(&mut driver, Duration::from_millis(5));
        let entry = &driver.net.as_ref().unwrap().subscriptions[0];
        let (receive, old) = (entry.endpoint, entry.sockets[0].endpoint.unwrap());
        fail_for_good(&mut driver, &device, old);
        device.lock().unwrap().busy = Some((Call::Open, Err(refusal)));
        pump(&mut [&mut driver], |drivers| {
            drivers[0].network_control_recoveries().failed == 1
        });
        run_for(&mut driver, Duration::from_millis(50));
        let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
        assert_eq!(role.waits_for_control((receive, STREAM)), waits);
        assert_eq!(
            role.failed_controls(),
            0,
            "it still names the one that went"
        );

        let state = driver.network_path_states(&handle)[0];
        let expected = if waits {
            PathControls::Waits(NoPathSocket::NoAddress { interface: 9 })
        } else {
            PathControls::ReceiveEndpoint(NoPathSocket::Refused { errno: Some(5) })
        };
        assert_eq!(state.controls, expected);
        assert!(!state.recovering && state.in_fallback());

        // An address that is found missing later ends that, and one that comes back too.
        if !waits {
            device.lock().unwrap().busy = Some((Call::Open, Err(no_address)));
            let address = NoPathSocket::NoAddress { interface: 9 };
            pump(&mut [&mut driver], |drivers| {
                let state = drivers[0].network_path_states(&handle)[0];
                state.controls == PathControls::Waits(address)
            });
            run_for(&mut driver, Duration::from_millis(5));
            let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
            assert!(role.waits_for_control((receive, STREAM)));
            assert_eq!(role.paths_moved, 1, "its binding goes on");
        }
        device.lock().unwrap().busy = None;
        pump(&mut [&mut driver], |drivers| {
            let state = drivers[0].network_path_states(&handle)[0];
            state.controls == PathControls::Interface(9)
        });
        run_for(&mut driver, Duration::from_millis(5));
        let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
        assert!(!role.waits_for_control((receive, STREAM)));
    }
}

/// A path without an address uses its receive endpoint while the system refuses its socket.
/// Once its interface has no address either, it waits, and what is bound there ends: nothing
/// leaves from a path that waits.
#[test]
fn a_path_that_begins_to_wait_ends_what_is_bound() {
    let (mut driver, device) = driver_with_room(16);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    device.lock().unwrap().interfaces.push((any, 9));
    for (bind, config) in [unnamed(), path(2)] {
        let _ = driver.net.as_mut().unwrap().hold_endpoint(bind, config);
    }
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    run_for(&mut driver, Duration::from_millis(5));
    let receive = driver.net.as_ref().unwrap().subscriptions[0].endpoint;
    let of = |driver: &Scripted| driver.network_path_states(&handle)[0].controls;
    let refused = NoPathSocket::Refused { errno: Some(5) };
    assert_eq!(of(&driver), PathControls::ReceiveEndpoint(refused));
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert_eq!(role.paths_moved, 0);

    let mut held = device.lock().unwrap();
    (held.busy, held.bare, held.answers) = (None, Some(9), true);
    drop(held);
    let waits = PathControls::Waits(NoPathSocket::NoAddress { interface: 9 });
    pump(&mut [&mut driver], |drivers| of(&*drivers[0]) == waits);
    run_for(&mut driver, Duration::from_millis(5));
    let role = driver.net.as_mut().unwrap().receiver_role().unwrap();
    assert!(role.waits_for_control((receive, STREAM)));
    assert_eq!(role.paths_moved, 1, "its binding goes on");
}

/// The longest record of each state is whole in the error log, and begins with the path and
/// what happened to it.
#[test]
fn each_record_of_a_path_fits_the_error_log() {
    let (mut driver, _device) = driver_with_room(16);
    let state = |controls| NetworkPathState {
        path: 3,
        address: [255, 255, 255, 255].into(),
        controls,
        recovering: false,
        last_reply_ns: None,
        unanswered: u64::MAX,
        without_replies: true,
        failures: ControlSendFailures::default(),
    };
    let errno = i32::MIN;
    let fallback = |reason| PathControls::Address(CapabilityState::Fallback(reason));
    let from = PathControls::ReceiveEndpoint;
    let mut all = vec![
        (
            PathControls::Address(CapabilityState::NotRequested),
            "alone",
        ),
        (fallback(Reason::Denied { errno }), "Denied"),
        (fallback(Reason::Unsupported { errno }), "Unsupported"),
        (from(NoPathSocket::TableFull), "no place"),
        (from(NoPathSocket::Busy), "ring is full"),
        (
            from(NoPathSocket::Refused { errno: Some(errno) }),
            "os error",
        ),
        (from(NoPathSocket::Refused { errno: None }), "not be opened"),
        (from(NoPathSocket::OtherInterface), "not on the interface"),
        (from(NoPathSocket::StillBound), "established again"),
        (
            PathControls::Waits(NoPathSocket::UnknownInterface),
            "not known",
        ),
        (
            PathControls::Away(PathAway::InterfaceGone),
            "interface is gone",
        ),
        (PathControls::Away(PathAway::PortInUse), "port is in use"),
        (PathControls::NoAddress, "no interface has an address"),
    ];
    let interface = u32::MAX;
    let none = PathControls::Waits(NoPathSocket::NoAddress { interface });
    all.push((none, "has no address"));
    let mut texts = std::collections::BTreeSet::new();
    let mut endpoint = 0;
    let mut check = |state, of, says: &str| {
        // Another subscription each time: the log counts the repetitions of a record.
        endpoint += 1;
        let subscription = NetworkSubscription {
            endpoint: EndpointId(endpoint),
            stream_id: i32::MIN,
        };
        let change = PathChange::new(subscription, state, of);
        let whole = change.to_string();
        driver.record_path_change(&change);
        let (.., logged) = records(&driver).pop().unwrap();
        assert_eq!(logged, whole, "it was cut");
        assert!(
            logged.starts_with("path 3 ") && logged.contains(says),
            "{logged}"
        );
        assert!(logged.ends_with("stream -2147483648, address 255.255.255.255"));
        assert!(texts.insert(logged), "two states read the same");
    };
    for (controls, says) in all {
        check(state(controls), (false, true), says);
    }
    let back = state(PathControls::Interface(u32::MAX));
    check(back, (false, false), "4294967295");
    let missing = state(PathControls::Missing(MissingPath::Failed));
    check(missing, (false, false), "any more");
    check(back, (true, true), "reverse path filter");
    check(back, (true, false), "replies again");
}

/// A driver holds each path to its row in the table: what the receiver was told of the next
/// exchange, what a binding there does when the path comes into the state, and whether the
/// port is free for another group. One path goes through every state in which it is there.
#[test]
fn a_path_does_in_each_state_what_the_table_says() {
    let (mut driver, device) = path_with_short_liveness();
    let handle = add(&mut driver, STREAM, (unnamed(), &[path(2)]), false, 1).unwrap();
    let mut seen = Vec::new();
    let mut check = |driver: &mut Scripted, stage: PathStage| {
        let of = |driver: &Scripted| PathStage::of(driver.network_path_states(&handle)[0].controls);
        pump(&mut [&mut *driver], |drivers| of(&*drivers[0]) == stage);
        // The receiver has the last command by then.
        run_for(driver, Duration::from_millis(5));
        assert_eq!(of(driver), stage);
        let row = stage.row();
        let net = driver.net.as_mut().unwrap();
        let entry = &net.subscriptions[0];
        let (receive, socket) = (entry.endpoint, entry.sockets[0].endpoint);
        let (bind, _) = unnamed();
        let (_, other) = path_to(group(97, bind.port()), 3);
        let held = net.endpoints.is_active(receive) || net.endpoints.reserved(bind, other);
        assert_eq!(held, row.port == Port::Held, "{stage:?}");
        let role = net.receiver_role().unwrap();
        let of = (receive, STREAM);
        let waits = role.waits_for_control(of);
        match row.sends {
            Sends::Nothing => assert!(waits, "{stage:?}"),
            Sends::Socket => assert!(!waits && role.control_of(of) == socket, "{stage:?}"),
            // The next exchange of one that is still bound leaves from its socket.
            Sends::Receive => assert!(!waits && role.control_of(of) == socket, "{stage:?}"),
            Sends::AsBefore => {}
        }
        seen.push(stage);
        role.paths_moved
    };
    let failing = |driver: &mut Scripted, device: &Knobs| {
        let entry = &driver.net.as_ref().unwrap().subscriptions[0];
        let socket = entry.sockets[0].endpoint.unwrap();
        fail_for_good(driver, device, socket);
        device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    };
    let receive = driver.net.as_ref().unwrap().subscriptions[0].endpoint;
    let bound = |driver: &Scripted, on_receive| {
        let mut heard = Heard::default();
        heard.add(Replies::default(), on_receive);
        let entry = &driver.net.as_ref().unwrap().subscriptions[0];
        entry.states.cells[0]
            .as_ref()
            .unwrap()
            .tell(&heard, |_| false);
    };

    let _ = check(&mut driver, PathStage::OnSocket);
    failing(&mut driver, &device);
    let _ = check(&mut driver, PathStage::Reopening);
    let before = check(&mut driver, PathStage::OnReceive);
    bound(&driver, true);
    device.lock().unwrap().busy = None;
    let net = driver.net.as_mut().unwrap();
    net.receiver_role().unwrap().stop_telling();
    let after = check(&mut driver, PathStage::StillBound);
    assert_eq!(after, before, "a path that is bound keeps its source");
    bound(&driver, false);
    let before = check(&mut driver, PathStage::OnSocket);

    // The interface has no address for a while, and its socket stays.
    let mut held = device.lock().unwrap();
    (held.tells, held.bare, held.answers) = (true, Some(9), true);
    drop(held);
    let _ = check(&mut driver, PathStage::NoAddress);
    device.lock().unwrap().bare = None;
    let after = check(&mut driver, PathStage::OnSocket);
    assert_eq!(after, before, "its binding ended");

    // Its socket goes, and the interface has no address any more.
    failing(&mut driver, &device);
    let before = check(&mut driver, PathStage::OnReceive);
    let mut held = device.lock().unwrap();
    (held.busy, held.bare, held.answers) = (None, Some(9), true);
    drop(held);
    let after = check(&mut driver, PathStage::Waits);
    assert_eq!(after, before + 1, "no binding is left");

    let gone = OpenError::Os {
        operation: "setsockopt IP_ADD_MEMBERSHIP",
        errno: 19,
    };
    let mut held = device.lock().unwrap();
    (held.busy, held.bare) = (Some((Call::Reopen, Err(gone))), None);
    drop(held);
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.return_with_interface(receive);
    endpoints.reset(links, receive).unwrap();
    let before = check(&mut driver, PathStage::Away);
    device.lock().unwrap().busy = None;
    let after = check(&mut driver, PathStage::OnSocket);
    assert_eq!(after, before, "the interface is the one it had");

    // Without the leave to come back it fails for good.
    device.lock().unwrap().busy = Some((Call::Reopen, Err(FAULT)));
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, receive).unwrap();
    let _ = check(&mut driver, PathStage::Failed);
    for pair in seen.windows(2) {
        let next = pair[0].row().next;
        assert!(next.iter().any(|(to, _)| *to == pair[1]), "{pair:?}");
    }
    // The two others are of paths that are not there.
    for row in &ROWS {
        let there = ![PathStage::Tried, PathStage::Refused].contains(&row.stage);
        assert_eq!(seen.contains(&row.stage), there, "{:?}", row.stage);
    }
}

/// A driver whose recoveries take 100 ms, with an interface for a path without an address.
fn path_with_short_liveness() -> (Scripted, Knobs) {
    let mut backend = Local::new();
    backend.isolates = true;
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    backend.device.lock().unwrap().interfaces = vec![(any, 9), (on(2), 2), (on(3), 3)];
    let mut config = config(ThreadingMode::Shared);
    let agents = &mut config.network.as_mut().unwrap().agents;
    agents.image_liveness_timeout = 200_000_000;
    scripted_on(backend, config)
}
