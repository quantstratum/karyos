// SPDX-License-Identifier: Apache-2.0

//! The driver's part in the recovery of a unicast control endpoint that failed
//! for good (ADR-0154 decisions 6 and 7): when it opens it again, for how long,
//! and what its subscriptions hold meanwhile. The failure is a reopen that
//! the backend refuses, as a reset can meet it.

use super::control_reopen::{
    FAULT, Knobs, STREAM, Scripted, fail_for_good, failures, plain, run_for, scripted,
};
use super::*;
use crate::diagnostics::ErrorCode;
use crate::net::{ControlRecoveries, EndpointPurpose};

/// Half of it is the time for a recovery: 400 ms.
const LIVENESS: u64 = 800_000_000;

fn channel_of_any_interface() -> UdpConfig {
    UdpConfig {
        interface: Some(Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
        nak_control: Vec::new(),
        ..plain()
    }
}

/// A driver with one subscription, whose control endpoint is active.
fn subscribed(mode: ThreadingMode) -> (Scripted, Knobs, EndpointId) {
    let mut config = config(mode);
    let network = config.network.as_mut().unwrap();
    network.agents.image_liveness_timeout = LIVENESS;
    network.agents.sm_interval = 20_000_000;
    network.agents.sender_heartbeat_interval = 20_000_000;
    let (mut driver, device) = scripted(config);
    let _ = driver
        .add_network_subscription(STREAM, &channel_of_any_interface())
        .unwrap();
    let endpoint = wait_other(&mut driver, None);
    (driver, device, endpoint)
}

fn held(driver: &Scripted) -> Option<EndpointId> {
    driver.net.as_ref().unwrap().solicit_endpoint_id()
}

/// Runs `driver` until its subscription has an active control endpoint other
/// than `old`.
fn wait_other(driver: &mut Scripted, old: Option<EndpointId>) -> EndpointId {
    pump(&mut [driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        held(drivers[0]).is_some_and(|now| Some(now) != old && net.endpoints.is_active(now))
    });
    held(driver).unwrap()
}

/// The messages about recoveries that ended, with their results.
fn outcomes(driver: &Scripted) -> Vec<(u64, String)> {
    records(driver)
        .into_iter()
        .filter(|(code, ..)| *code == ErrorCode::ControlEndpointRecovery as u32)
        .map(|(_, key, message)| (key[1], message))
        .collect()
}

/// It comes back in every mode. Each subscription holds it, also
/// one that was added meanwhile, and one that is added later.
#[test]
fn a_failed_control_endpoint_comes_back() {
    for mode in [
        ThreadingMode::Shared,
        ThreadingMode::Dedicated,
        ThreadingMode::SharedNetwork,
    ] {
        let (mut driver, device, old) = subscribed(mode);
        fail_for_good(&mut driver, &device, old);
        assert_eq!(held(&driver), Some(old), "{mode:?}");
        let _ = driver
            .add_network_subscription(STREAM + 1, &channel_of_any_interface())
            .unwrap();
        let new = wait_other(&mut driver, Some(old));
        let _ = driver
            .add_network_subscription(STREAM + 2, &channel_of_any_interface())
            .unwrap();
        let net = driver.net.as_ref().unwrap();
        assert!(
            net.subscriptions
                .iter()
                .all(|entry| entry.solicit == Some(new))
        );
        let row = net.send_endpoints.iter().find(|row| row.endpoint == new);
        assert_eq!(row.unwrap().users, 3, "{mode:?}");
        let failures = failures(&driver);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("opens another"), "{failures:?}");
        run_for(&mut driver, Duration::from_millis(5));
        let outcomes = outcomes(&driver);
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert_eq!(outcomes[0].0, 1, "{outcomes:?}");
        let expected = ControlRecoveries {
            recovered: 1,
            ..ControlRecoveries::default()
        };
        assert_eq!(driver.network_control_recoveries(), expected, "{mode:?}");
    }
}

/// Every error is tried again, with a pause that doubles, until half of the
/// liveness has passed. Then the receiver gives it up, and the next one is at a
/// new port as soon as there is one.
#[test]
fn a_control_endpoint_that_does_not_come_back_in_time_is_given_up() {
    let (mut driver, device, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let begin = std::time::Instant::now();
    pump(&mut [&mut driver], |drivers| {
        !outcomes(drivers[0]).is_empty()
    });
    let took = begin.elapsed();
    assert!(took >= Duration::from_millis(380), "{took:?}");
    // Due after 10, 30, 70, 150 and 310 ms, and at once at a new port.
    let tries = driver.network_solicit_endpoint_failures();
    assert!((2..=7).contains(&tries), "{tries}");
    let ended = outcomes(&driver);
    assert_eq!(ended[0].0, 2, "{ended:?}");
    assert!(ended[0].1.contains("0 images ended"), "{ended:?}");
    assert_eq!(held(&driver), Some(old));
    device.lock().unwrap().busy = None;
    let _ = wait_other(&mut driver, Some(old));
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(outcomes(&driver).len(), 1);
    let expected = ControlRecoveries {
        failed: 1,
        ..ControlRecoveries::default()
    };
    assert_eq!(driver.network_control_recoveries(), expected);
}

/// An endpoint that fails again within a second has no new deadline: when the
/// first one has passed it is given up at once.
#[test]
fn a_control_endpoint_that_fails_again_keeps_its_deadline() {
    let (mut driver, device, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    let new = wait_other(&mut driver, Some(old));
    // It works for longer than the 400 ms, and for less than a second.
    run_for(&mut driver, Duration::from_millis(450));
    fail_for_good(&mut driver, &device, new);
    let begin = std::time::Instant::now();
    pump(&mut [&mut driver], |drivers| {
        outcomes(drivers[0]).len() == 2
    });
    let took = begin.elapsed();
    assert!(took < Duration::from_millis(300), "{took:?}");
    let results: Vec<u64> = outcomes(&driver)
        .iter()
        .map(|(result, _)| *result)
        .collect();
    assert_eq!(results, [1, 2]);
}

/// One that worked for a second gets the whole time again.
#[test]
fn a_control_endpoint_that_worked_for_a_second_gets_a_new_deadline() {
    let (mut driver, device, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    let new = wait_other(&mut driver, Some(old));
    run_for(&mut driver, Duration::from_millis(1100));
    fail_for_good(&mut driver, &device, new);
    let _ = wait_other(&mut driver, Some(new));
    run_for(&mut driver, Duration::from_millis(5));
    assert_eq!(driver.network_control_recoveries().recovered, 2);
}

/// The last subscription goes while the endpoint that was opened for it is not in
/// use yet. One that comes in the same cycle holds that endpoint, and the later ones
/// share it with that one: the family has one control endpoint.
#[test]
fn a_subscription_after_the_last_one_shares_the_endpoint_that_was_opened() {
    let (mut driver, device, old) = subscribed(ThreadingMode::Shared);
    // This backend says nothing of the port that an endpoint got: it is this one.
    let address = SocketAddr::from(([0, 0, 0, 0], free_port()));
    let mut rows = driver.net.as_mut().unwrap().send_endpoints.iter_mut();
    rows.find(|row| row.endpoint == old).unwrap().local = address;
    fail_for_good(&mut driver, &device, old);
    let solicits = |driver: &Scripted| -> Vec<EndpointId> {
        let rows = driver.net.as_ref().unwrap().send_endpoints.iter();
        rows.filter(|row| row.purpose == EndpointPurpose::Solicit && row.endpoint != old)
            .map(|row| row.endpoint)
            .collect()
    };
    pump(&mut [&mut driver], |drivers| {
        !solicits(&*drivers[0]).is_empty()
    });
    let opened = solicits(&driver)[0];
    assert_eq!(held(&driver), Some(old), "it is not in use yet");
    let net = driver.net.as_ref().unwrap();
    assert_eq!(net.endpoints.local_address(opened), Some(address));
    let entry = &driver.net.as_ref().unwrap().subscriptions[0];
    let last = crate::net::NetworkSubscription {
        endpoint: entry.endpoint,
        stream_id: entry.stream_id,
    };
    assert!(driver.remove_network_subscription(last).unwrap());
    let any = channel_of_any_interface();
    let _ = driver.add_network_subscription(STREAM + 1, &any).unwrap();
    assert_eq!(held(&driver), Some(opened));
    run_for(&mut driver, Duration::from_millis(5));
    let _ = driver.add_network_subscription(STREAM + 2, &any).unwrap();
    let one = wait_other(&mut driver, Some(old));
    let net = driver.net.as_ref().unwrap();
    let mut subscriptions = net.subscriptions.iter();
    assert!(subscriptions.all(|entry| entry.solicit == Some(one)));
    assert_eq!(solicits(&driver), [one]);
    let mut rows = net.send_endpoints.iter();
    assert_eq!(rows.find(|row| row.endpoint == one).unwrap().users, 2);
    assert_eq!(
        driver.network_control_recoveries(),
        ControlRecoveries::default()
    );
}

/// With its last subscription a recovery ends too. The next subscription opens
/// an endpoint of its own.
#[test]
fn a_recovery_ends_with_the_last_subscription() {
    let (mut driver, device, old) = subscribed(ThreadingMode::Shared);
    fail_for_good(&mut driver, &device, old);
    device.lock().unwrap().busy = Some((Call::Open, Err(FAULT)));
    let net = driver.net.as_mut().unwrap();
    let entry = &net.subscriptions[0];
    let handle = crate::net::NetworkSubscription {
        endpoint: entry.endpoint,
        stream_id: entry.stream_id,
    };
    assert!(driver.remove_network_subscription(handle).unwrap());
    run_for(&mut driver, Duration::from_millis(5));
    device.lock().unwrap().busy = None;
    pump(&mut [&mut driver], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    let _ = driver
        .add_network_subscription(STREAM, &channel_of_any_interface())
        .unwrap();
    let new = wait_other(&mut driver, None);
    assert_ne!(new, old);
    assert_eq!(
        driver.network_control_recoveries(),
        ControlRecoveries::default()
    );
}
