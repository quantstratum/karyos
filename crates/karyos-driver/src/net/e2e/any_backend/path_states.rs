// SPDX-License-Identifier: Apache-2.0

//! What the operator reads of the declared paths of a subscription (ADR-0158 decision 8):
//! their states, the gauges and the records.

use karyos_io::backend::{CapabilityState, Reason, SendError};
use karyos_sys::alloc_count::count_allocations;

use super::control_reopen::{FAULT, Knobs, Scripted, fail_for_good, run_for, scripted_on};
use super::path_sockets::{driver_with_room, unnamed};
use super::refused_paths::{add, group, on, path, path_to};
use super::*;
use crate::agents::path_health::Fault;
use crate::capabilities::{PATHS_IN_FALLBACK_LABEL, PATHS_WITHOUT_REPLIES_LABEL};
use crate::diagnostics::ErrorCode;
use crate::net::{
    ControlSendFailures, LaterRoute, MissingPath, NetworkPathState, NoPathSocket, PathControls,
};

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
