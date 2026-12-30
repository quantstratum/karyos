// SPDX-License-Identifier: Apache-2.0

//! The conductor's network: start, duty, failure and shutdown.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::SocketAddr;
use std::time::Duration;

use karyos_io::backend::driver::EndpointRequest;

use super::NetworkConfig;
use crate::agents::{AgentCommand, AgentKind, ThreadingMode};
use crate::embedded::{DriverConfig, EmbeddedDriver};
use crate::error::DriverError;

fn driver(threading: ThreadingMode) -> EmbeddedDriver {
    EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap()
}

/// Opens a loopback endpoint through the conductor's table and runs duty
/// cycles until both agents hold its halves.
fn open_endpoint(driver: &mut EmbeddedDriver) {
    let net = driver.net.as_mut().unwrap();
    let (endpoints, links) = net.endpoints_mut();
    let loopback = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let endpoint = endpoints.open(links, loopback).unwrap();
    for _ in 0..2000 {
        let _ = driver.do_work().unwrap();
        let net = driver.net.as_mut().unwrap();
        if net.endpoints_mut().0.is_active(endpoint) {
            return;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!("the endpoint never became active");
}

/// Without a network configuration nothing starts and there is nothing to
/// close.
#[test]
fn a_driver_without_network_starts_no_agent() {
    let mut driver = EmbeddedDriver::new().unwrap();
    assert!(driver.net.is_none());
    let _ = driver.do_work().unwrap();
    assert!(driver.close_network().is_none());
}

/// In every threading mode the agents serve the conductor's commands
/// through the duty cycle, and closing reclaims the endpoint cleanly.
#[test]
fn the_duty_cycle_serves_the_agents_in_every_mode() {
    for mode in [
        ThreadingMode::Shared,
        ThreadingMode::SharedNetwork,
        ThreadingMode::Dedicated,
    ] {
        let mut driver = driver(mode);
        assert!(driver.net.as_ref().unwrap().is_running());
        open_endpoint(&mut driver);
        let shutdown = driver.close_network().unwrap();
        assert!(shutdown.agents_stopped, "{mode:?}");
        assert_eq!(shutdown.endpoints_retired, 1, "{mode:?}");
        assert_eq!(shutdown.endpoints_dropped, 0, "{mode:?}");
        assert!(shutdown.failures.is_empty(), "{mode:?}: {shutdown:?}");
        assert!(shutdown.late.is_empty(), "{mode:?}");
        assert!(driver.close_network().is_none(), "closed once");
        // The driver keeps working without its network.
        let _ = driver.do_work().unwrap();
    }
}

/// The close accounts for every endpoint: one retires, one whose seats no
/// agent opened yet is dropped (ADR-0145 rule 10).
#[test]
fn a_close_accounts_for_every_endpoint() {
    let mut driver = driver(ThreadingMode::Shared);
    open_endpoint(&mut driver);
    let net = driver.net.as_mut().unwrap();
    let (endpoints, links) = net.endpoints_mut();
    let loopback = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let _ = endpoints.open(links, loopback).unwrap();
    // The agents' last cycle sees the stop before the commands.
    let shutdown = driver.close_network().unwrap();
    assert_eq!(
        (shutdown.endpoints_retired, shutdown.endpoints_dropped),
        (1, 1)
    );
}

/// DN-9: an agent thread that panics is fatal for the driver; the duty
/// cycle reports which agent failed, and closing still reclaims it.
#[test]
fn a_failed_agent_fails_the_duty_cycle() {
    let mut driver = driver(ThreadingMode::Dedicated);
    driver
        .net
        .as_ref()
        .unwrap()
        .links()
        .receiver
        .post(|_reply| AgentCommand::Panic)
        .unwrap();
    let mut failed = None;
    for _ in 0..2000 {
        if let Err(error) = driver.do_work() {
            failed = Some(error);
            break;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(
        failed,
        Some(DriverError::NetworkAgent {
            agent: AgentKind::Receiver
        })
    );
    let shutdown = driver.close_network().unwrap();
    assert!(!shutdown.failures.is_empty());
    assert!(shutdown.late.is_empty());
}

/// DN-9 in `Shared` mode: an agent that panics on the conductor's thread
/// is caught as on a runner thread, the error is latched, the failed agent
/// never runs again, and closing and dropping the driver do not panic.
#[test]
fn a_shared_agent_panic_is_a_driver_error() {
    let mut driver = driver(ThreadingMode::Shared);
    driver
        .net
        .as_ref()
        .unwrap()
        .links()
        .sender
        .post(|_reply| AgentCommand::Panic)
        .unwrap();
    let failed = Err(DriverError::NetworkAgent {
        agent: AgentKind::Sender,
    });
    assert_eq!(driver.do_work(), failed);
    assert_eq!(driver.do_work(), failed, "latched");
    let shutdown = driver.close_network().unwrap();
    assert!(shutdown.late.is_empty());
    drop(driver);
}

/// karyos#1566: when a Shared agent fails, both agents give their halves back
/// at once, on the conductor's thread, as a failed agent thread does. For the
/// sockets the halves leave the tables at the failure; their descriptors close
/// with the network, where the endpoint still retires.
#[test]
fn a_shared_agent_failure_takes_the_halves_at_once() {
    fn halves_held(driver: &EmbeddedDriver) -> usize {
        let halves = &driver.net.as_ref().unwrap().shared_halves;
        halves.sender.len() + halves.receiver.len()
    }

    let mut driver = driver(ThreadingMode::Shared);
    open_endpoint(&mut driver);
    assert_eq!(halves_held(&driver), 2);
    let links = driver.net.as_ref().unwrap().links();
    links.receiver.post(|_reply| AgentCommand::Panic).unwrap();
    assert!(driver.do_work().is_err());
    assert_eq!(halves_held(&driver), 0);
    let shutdown = driver.close_network().unwrap();
    assert_eq!(shutdown.endpoints_retired, 1);
}

/// Dropping a driver whose agent thread does not stop in time joins it
/// instead of detaching it (wiring note W-g).
#[test]
fn dropping_the_driver_joins_a_late_agent() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::time::Instant;

    let mut network = NetworkConfig {
        threading: ThreadingMode::Dedicated,
        ..NetworkConfig::default()
    };
    network.agents.stop_timeout = Duration::from_millis(1);
    let driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let gate = Arc::new(AtomicU8::new(crate::agents::BLOCK_ARMED));
    let command = Arc::clone(&gate);
    driver
        .net
        .as_ref()
        .unwrap()
        .links()
        .sender
        .post(|_reply| AgentCommand::Block(command))
        .unwrap();
    // The sender is blocked for certain before the drop (karyos#1067,
    // #1268 review): its gate says so, no fixed wait.
    let deadline = Instant::now() + Duration::from_secs(30);
    while gate.load(Ordering::Acquire) != crate::agents::BLOCK_ENTERED {
        assert!(Instant::now() < deadline, "the sender never blocked");
        std::thread::yield_now();
    }
    // Released only once the drop started and its 1 ms stop timeout has
    // long passed, so the stop has classified the sender late; the instant
    // of the release is recorded.
    let dropping = Arc::new(AtomicBool::new(false));
    let released = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let releaser = {
        let (gate, dropping, released) = (
            Arc::clone(&gate),
            Arc::clone(&dropping),
            Arc::clone(&released),
        );
        std::thread::spawn(move || {
            while !dropping.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_millis(100));
            *released.lock().unwrap() = Some(Instant::now());
            gate.store(crate::agents::BLOCK_RELEASED, Ordering::Release);
        })
    };
    dropping.store(true, Ordering::Release);
    drop(driver);
    let returned = Instant::now();
    // The drop returned only after the release: a driver that detached the
    // late sender would have returned at once, before it. (The releaser
    // drops its own handle on the gate when it ends, so a count taken here
    // would race; the count below is checked once it is joined.)
    releaser.join().unwrap();
    let released = released.lock().unwrap().expect("never released");
    assert!(returned >= released, "the drop returned before the release");
    assert_eq!(Arc::strong_count(&gate), 1);
}

/// A close with a late agent joins nothing: its open endpoint counts as
/// dropped, not retired.
#[test]
fn an_endpoint_of_a_late_agent_counts_as_dropped() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::Instant;

    let mut network = NetworkConfig {
        threading: ThreadingMode::Dedicated,
        ..NetworkConfig::default()
    };
    network.agents.stop_timeout = Duration::from_millis(1);
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    open_endpoint(&mut driver);
    let gate = Arc::new(AtomicU8::new(crate::agents::BLOCK_ARMED));
    let command = Arc::clone(&gate);
    let sender = &driver.net.as_ref().unwrap().links().sender;
    sender.post(|_reply| AgentCommand::Block(command)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while gate.load(Ordering::Acquire) != crate::agents::BLOCK_ENTERED {
        assert!(Instant::now() < deadline, "the sender never blocked");
        std::thread::yield_now();
    }
    let shutdown = driver.close_network().unwrap();
    // Before the assertions: a failed one would leave the thread blocked.
    gate.store(crate::agents::BLOCK_RELEASED, Ordering::Release);
    assert!(!shutdown.late.is_empty());
    assert_eq!(
        (shutdown.endpoints_retired, shutdown.endpoints_dropped),
        (0, 1)
    );
    for late in shutdown.late {
        let _ = late.join();
    }
}

/// ADR-0145 rule 4 in `Shared` mode, for a network dropped without a close:
/// the halves go before the endpoint table and its backend, and so does what
/// they gave back after a failure. They alone hold the socket, so its port is
/// free once they are gone.
#[test]
fn a_dropped_shared_network_drops_its_halves_before_the_table() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    for given_back in [false, true] {
        let mut driver = driver(ThreadingMode::Shared);
        open_endpoint(&mut driver);
        if given_back {
            let links = driver.net.as_ref().unwrap().links();
            links.receiver.post(|_reply| AgentCommand::Panic).unwrap();
            assert!(driver.do_work().is_err());
            assert_eq!(driver.net.as_ref().unwrap().returned_halves.len(), 2);
        }
        let (endpoints, _) = driver.net.as_mut().unwrap().endpoints_mut();
        let bound = endpoints.capabilities().next().unwrap().1.local;
        assert!(
            std::net::UdpSocket::bind(bound).is_err(),
            "the halves hold it"
        );
        let free = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&free);
        endpoints.on_drop = Some(crate::agents::test_backend::OnDrop(Box::new(move || {
            // A child process of another test can hold it a moment longer
            // (karyos#1573).
            for _ in 0..1000 {
                if std::net::UdpSocket::bind(bound).is_ok() {
                    seen.store(true, Ordering::Release);
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })));
        drop(driver.net.take());
        assert!(
            free.load(Ordering::Acquire),
            "a half outlived the table, given back: {given_back}"
        );
    }
}

/// A network dropped without a close, with its agents on threads, asks them to
/// stop before its endpoint table goes. It does not wait for them (ADR-0145
/// rule 7).
#[test]
fn a_dropped_network_stops_its_agent_threads_before_the_table() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    for mode in [ThreadingMode::SharedNetwork, ThreadingMode::Dedicated] {
        let mut driver = driver(mode);
        let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
        let stops = [links.sender.stop_flag(), links.receiver.stop_flag()];
        let asked = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&asked);
        endpoints.on_drop = Some(crate::agents::test_backend::OnDrop(Box::new(move || {
            let all = stops.iter().all(|stop| stop.load(Ordering::Acquire));
            seen.store(all, Ordering::Release);
        })));
        drop(driver.net.take());
        assert!(asked.load(Ordering::Acquire), "{mode:?}");
    }
}

/// Dropping a driver with running agent threads stops them.
#[test]
fn dropping_the_driver_stops_its_agents() {
    let mut driver = driver(ThreadingMode::Dedicated);
    open_endpoint(&mut driver);
    drop(driver);
}

/// An agent configuration the agents refuse fails the driver's start.
#[test]
fn an_invalid_agent_configuration_is_refused() {
    let mut network = NetworkConfig::default();
    network.agents.command_capacity = 0;
    let built = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    });
    assert!(matches!(built, Err(DriverError::InvalidConfig)));
}

/// karyos#1569, karyos#1695: when a failed control endpoint is opened again, by
/// the clock alone. The first pause is 10 ms, each refused try doubles it up to
/// 1 s, and it stays there without an end. A new endpoint that fails at once
/// goes on from the pause it had; one that was held for 1 s begins again.
#[test]
fn the_pause_before_a_reopen_doubles_to_a_second_and_begins_again_after_a_stable_one() {
    use super::Reopen;
    use crate::agents::EndpointId;

    const MS: u64 = 1_000_000;
    // The pause ends at that time and not a nanosecond before.
    let due_after = |reopen: &Reopen, from: u64, pause: u64| {
        assert!(!reopen.due(from + pause - 1, None), "{pause}: {reopen:?}");
        assert!(reopen.due(from + pause, None), "{pause}: {reopen:?}");
        from + pause
    };
    let new = Some(EndpointId(7));
    let mut reopen = Reopen::default();
    assert!(!reopen.due(u64::MAX, None), "nothing failed");

    let mut now = 5;
    reopen.failed(now);
    for pause in [10, 20, 40, 80, 160, 320, 640, 1000, 1000] {
        now = due_after(&reopen, now, pause * MS);
        assert!(!reopen.due(now, new), "there is one");
        reopen.refused(now);
    }
    for _ in 0..100_000 {
        now = due_after(&reopen, now, 1000 * MS);
        reopen.refused(now);
    }

    // It opens at last, and fails just before it has been held for 1 s.
    now += 1000 * MS;
    reopen.told(now, new);
    assert!(!reopen.due(u64::MAX, None), "replaced");
    now += 1000 * MS - 1;
    reopen.failed(now);
    now = due_after(&reopen, now, 1000 * MS);
    // Then one that is held for 1 s.
    reopen.told(now, new);
    now += 1000 * MS;
    reopen.failed(now);
    now = due_after(&reopen, now, 10 * MS);
    // Its replacement fails at once, and so does the next, of which the
    // receiver was not told yet.
    reopen.told(now, new);
    reopen.failed(now);
    now = due_after(&reopen, now, 20 * MS);
    reopen.failed(now);
    let _ = due_after(&reopen, now, 40 * MS);
}
