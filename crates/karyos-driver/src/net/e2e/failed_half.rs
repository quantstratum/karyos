// SPDX-License-Identifier: Apache-2.0

//! A receiving half that stops on an error of its socket (karyos#1572), on
//! real sockets and in every threading mode: the driver resets the endpoint
//! by itself and data arrives again. One test destroys the socket for real,
//! in the privileged gate (`scripts/privileged-test.sh`); the others give
//! the half the error that such a destroy gives.

use karyos_client::ClientPublication;
use karyos_io::sockets::ops::Errno;

use super::*;
use crate::agents::ring;
use crate::agents::{
    AgentCommand, AgentEvent, AgentKind, AgentLink, BLOCK_ARMED, BLOCK_ENTERED, BLOCK_RELEASED,
    EndpointId,
};
use crate::diagnostics::ErrorCode;
use crate::net::{DefaultBackend, NetworkPublicationState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

const MODES: [ThreadingMode; 3] = [
    ThreadingMode::Shared,
    ThreadingMode::Dedicated,
    ThreadingMode::SharedNetwork,
];

/// Stops the receiving half of `endpoint` as a destroyed socket does.
fn fail_receive(driver: &EmbeddedDriver, endpoint: EndpointId) {
    let links = driver.net.as_ref().unwrap().links();
    links
        .receiver
        .post(|_reply| AgentCommand::FailReceive {
            endpoint,
            errno: Errno::CONNABORTED,
        })
        .unwrap();
}

/// Sends `count` numbered messages of 1000 bytes on `lane` and reads each
/// of them, once and in order: more than a window of them needs the
/// receiver's status messages.
fn delivers(
    drivers: &mut [&mut EmbeddedDriver],
    lane: &mut ClientPublication<HeapTerms>,
    reader: &mut AggregateSubscription<HeapTerms>,
    count: u32,
) {
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(drivers, |_| {
        while sent < count {
            let mut message = [0; 1000];
            message[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&message).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(
            |bytes, _, _| {
                assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), seen);
                seen += 1;
            },
            BUDGET,
        );
        seen >= count
    });
}

/// The `EndpointHalfFailed` records of the error log: key and message.
fn records(driver: &EmbeddedDriver) -> Vec<([u64; 2], String)> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        if record.code == crate::diagnostics::ErrorCode::EndpointHalfFailed as u32 {
            found.push((record.key, record.message.to_string()));
        }
    });
    found
}

/// Pumps until `driver`, one of `drivers`, has reset an endpoint.
fn wait_reopened(drivers: &mut [&mut EmbeddedDriver], driver: usize, count: u64) {
    pump(drivers, |drivers| {
        drivers[driver].net.as_ref().unwrap().reopened() >= count
    });
}

/// A subscriber whose receiving half stopped gets data again, on the same
/// image and from the same publication, and the error log names the
/// endpoint, its address and the error, once.
#[test]
fn a_subscriber_receives_again_after_its_receiving_half_failed() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        let address = b.network_subscription_address(10).unwrap();
        let endpoint = only_endpoint(&mut b);

        fail_receive(&b, endpoint);
        wait_reopened(&mut [&mut a, &mut b], 1, 1);
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(b.network_subscription_address(10), Some(address));
        let records = records(&b);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(endpoint.0), 2], "{mode:?}");
        for part in ["receiving half", &address.to_string(), "recv", "resets"] {
            assert!(records[0].1.contains(part), "{part}: {records:?}");
        }
    }
}

/// A publisher whose receiving half stopped gets the status messages again:
/// it sends more than a window, and the publication stays `Active`.
#[test]
fn a_publisher_sends_on_after_its_receiving_half_failed() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        let net = a.net.as_ref().unwrap();
        let endpoint = net.publication_route(publication.registration()).unwrap().0;

        fail_receive(&a, endpoint);
        wait_reopened(&mut [&mut a, &mut b], 0, 1);
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(
            a.network_publication_state(&publication),
            Some(NetworkPublicationState::Active),
            "{mode:?}"
        );
        let records = records(&a);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(endpoint.0), 2], "{mode:?}");
    }
}

/// The endpoints of a multicast subscription, its data group and its control
/// endpoints, each come back after their receiving halves stopped, and the
/// group's data arrives again.
#[cfg(target_os = "linux")]
#[test]
fn every_endpoint_of_a_multicast_subscription_comes_back() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for mode in MODES {
        let at = |last| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 15, last)), free_port());
        let channel = UdpConfig {
            destination: Destination::Multicast {
                group: at(72),
                ttl: None,
            },
            nak_control: vec![at(73)],
            ..channel(ANY_PORT, true)
        };
        let (mut a, mut b) = (driver(mode), driver(mode));
        let _ = b.add_network_subscription(10, &channel).unwrap();
        let publication = a
            .add_network_publication(aggregate(10, 3, 1), &channel)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(10, 3);
            image.is_some()
        });
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);

        let endpoints = endpoints(&mut b);
        assert!(endpoints.len() >= 2, "{mode:?}: {endpoints:?}");
        for endpoint in &endpoints {
            fail_receive(&b, *endpoint);
        }
        let count = u64::try_from(endpoints.len()).unwrap();
        wait_reopened(&mut [&mut a, &mut b], 1, count);
        assert_eq!(b.net.as_ref().unwrap().endpoints_failed(), 0, "{mode:?}");
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(records(&b).len(), endpoints.len(), "{mode:?}");
    }
}

/// How an agent fails.
#[derive(Debug, Clone, Copy)]
enum End {
    Error,
    Panic,
}

const ENDS: [End; 2] = [End::Error, End::Panic];

type Link = AgentLink<DefaultBackend, HeapTerms>;

/// Makes the agent of `link` fail when it takes this command.
fn break_agent(link: &Link, end: End) {
    let broken = match end {
        // A reply slot of another ring: the answer breaks an invariant.
        End::Error => {
            let (foreign, _) =
                ring::ring::<AgentEvent<DefaultBackend>>(core::num::NonZeroUsize::MIN);
            let reply = foreign.reserve().unwrap();
            link.post(|_reply| AgentCommand::Ping { reply, token: 0 })
        }
        End::Panic => link.post(|_reply| AgentCommand::Panic),
    };
    broken.unwrap();
}

/// Waits for what another thread does, without a cycle of any driver.
fn wait(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::yield_now();
    }
}

/// Holds an agent on its own thread in its next cycle, until the gate opens.
fn hold(link: &Link) -> Arc<AtomicU8> {
    let gate = Arc::new(AtomicU8::new(BLOCK_ARMED));
    link.post(|_reply| AgentCommand::Block(Arc::clone(&gate)))
        .unwrap();
    wait("the agent is held", || {
        gate.load(Ordering::Acquire) == BLOCK_ENTERED
    });
    gate
}

/// A driver with one endpoint in use, whose agents serve `budget` commands
/// in a cycle.
fn subscriber(mode: ThreadingMode, budget: u32) -> (EmbeddedDriver, EndpointId, SocketAddr) {
    let agents = AgentConfig {
        command_budget: budget,
        ..AgentConfig::default()
    };
    subscriber_with(mode, agents)
}

/// [`subscriber`] with the settings `agents`.
fn subscriber_with(
    mode: ThreadingMode,
    agents: AgentConfig,
) -> (EmbeddedDriver, EndpointId, SocketAddr) {
    let mut driver = driver_with(mode, agents);
    let _ = driver
        .add_network_subscription(10, &channel(ANY_PORT, true))
        .unwrap();
    let endpoint = only_endpoint(&mut driver);
    pump(&mut [&mut driver], |drivers| {
        let (table, _) = drivers[0].net.as_mut().unwrap().endpoints_mut();
        table.is_active(endpoint)
    });
    let address = bound(&driver, 10);
    (driver, endpoint, address)
}

/// The codes and keys of the error log.
fn codes(driver: &EmbeddedDriver) -> Vec<(u32, [u64; 2])> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        found.push((record.code, record.key));
    });
    found
}

/// Waits until `agent` of `driver` has failed on its own thread. The
/// conductor reads nothing meanwhile: it would still promise a reset.
fn wait_failed(driver: &EmbeddedDriver, agent: AgentKind) {
    let net = driver.net.as_ref().unwrap();
    wait("the agent has failed", || {
        net.failed_threads().contains(&agent)
    });
}

/// Runs `driver` until it says that `agent` failed, then a few cycles more.
fn run_until_failed(driver: &mut EmbeddedDriver, agent: AgentKind) {
    let failed = Err(DriverError::NetworkAgent { agent });
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let worked = driver.do_work();
        if worked == failed {
            break;
        }
        assert!(worked.is_ok(), "{worked:?}");
        assert!(std::time::Instant::now() < deadline, "no agent failed");
        std::thread::yield_now();
    }
    for _ in 0..3 {
        assert_eq!(driver.do_work(), failed);
    }
}

/// The error log has the failed receiving half of `endpoint` and then the
/// failure of `agent`, once each, and does not promise a reset.
fn assert_both(
    driver: &EmbeddedDriver,
    endpoint: EndpointId,
    address: SocketAddr,
    agent: AgentKind,
    case: &str,
) {
    let agent = if agent == AgentKind::Sender { 1 } else { 2 };
    let expected = [
        (
            ErrorCode::EndpointHalfFailed as u32,
            [u64::from(endpoint.0), 2],
        ),
        (ErrorCode::NetworkAgentFailed as u32, [agent, 0]),
    ];
    assert_eq!(codes(driver), expected, "{case}");
    let message = &records(driver)[0].1;
    for part in ["receiving half", &address.to_string(), "recv", "no longer"] {
        assert!(message.contains(part), "{case}: {part}: {message}");
    }
}

/// A half fails and its agent fails later in the same cycle, by an error or a
/// panic, before it gets to its reports: the error log has both (karyos#1585).
#[test]
fn a_half_and_its_agent_that_fail_in_one_cycle_are_both_in_the_error_log() {
    for mode in MODES {
        for end in ENDS {
            let case = format!("{mode:?} {end:?}");
            let (mut driver, endpoint, address) = subscriber(mode, 8);
            let receiver = &driver.net.as_ref().unwrap().links().receiver;
            // Both commands are there before the agent looks for more.
            let gate = (mode != ThreadingMode::Shared).then(|| hold(receiver));
            fail_receive(&driver, endpoint);
            break_agent(receiver, end);
            if let Some(gate) = gate {
                gate.store(BLOCK_RELEASED, Ordering::Release);
                wait_failed(&driver, AgentKind::Receiver);
            }
            run_until_failed(&mut driver, AgentKind::Receiver);
            assert_both(&driver, endpoint, address, AgentKind::Receiver, &case);
        }
    }
}

/// The report of a half was posted, and an agent failed before the conductor
/// read it: the error log has both (karyos#1585). On the thread of the
/// conductor only the agent that runs second can fail in between.
#[test]
fn a_report_posted_before_an_agent_failed_is_in_the_error_log() {
    for mode in MODES {
        for end in ENDS {
            let case = format!("{mode:?} {end:?}");
            let shared = mode == ThreadingMode::Shared;
            let budget = if shared { 8 } else { 1 };
            let (mut driver, endpoint, address) = subscriber(mode, budget);
            let links = driver.net.as_ref().unwrap().links();
            fail_receive(&driver, endpoint);
            let agent = if shared {
                break_agent(&links.sender, end);
                AgentKind::Sender
            } else {
                // One command in a cycle: it is held in a later cycle than
                // that of the failure, so the report is posted.
                let gate = hold(&links.receiver);
                break_agent(&links.receiver, end);
                gate.store(BLOCK_RELEASED, Ordering::Release);
                wait_failed(&driver, AgentKind::Receiver);
                AgentKind::Receiver
            };
            run_until_failed(&mut driver, agent);
            assert_both(&driver, endpoint, address, agent, &case);
        }
    }
}

/// The other agent runs on after a failure, on its own thread: a half of its
/// own that fails then is in the error log too (karyos#1585).
#[test]
fn a_half_that_fails_after_the_other_agent_is_in_the_error_log() {
    let (mut driver, endpoint, _) = subscriber(ThreadingMode::Dedicated, 8);
    let links = driver.net.as_ref().unwrap().links();
    break_agent(&links.sender, End::Panic);
    run_until_failed(&mut driver, AgentKind::Sender);
    assert!(records(&driver).is_empty());
    fail_receive(&driver, endpoint);
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while records(&driver).is_empty() {
        assert!(driver.do_work().is_err());
        assert!(std::time::Instant::now() < deadline, "no record");
        std::thread::yield_now();
    }
    let records = records(&driver);
    assert_eq!(records[0].0, [u64::from(endpoint.0), 2]);
    assert!(records[0].1.contains("no longer"), "{records:?}");
}

/// The receiver gives back its half of an endpoint that retires, before the
/// conductor has seen that the sender failed or after it. The close finds that
/// half, and the endpoint retires (karyos#1585).
#[test]
fn a_half_given_back_around_a_failure_still_retires_its_endpoint() {
    for after in [false, true] {
        let (mut driver, endpoint, _) = subscriber(ThreadingMode::Dedicated, 8);
        let (table, links) = driver.net.as_mut().unwrap().endpoints_mut();
        // The sender fails before it takes its call to give the half back.
        let sender = hold(&links.sender);
        break_agent(&links.sender, End::Panic);
        let receiver = after.then(|| hold(&links.receiver));
        table.retire(links, endpoint).unwrap();
        sender.store(BLOCK_RELEASED, Ordering::Release);
        wait_failed(&driver, AgentKind::Sender);
        if let Some(gate) = receiver {
            run_until_failed(&mut driver, AgentKind::Sender);
            gate.store(BLOCK_RELEASED, Ordering::Release);
        }
        // It is held behind that call, so its answer is posted.
        let links = driver.net.as_ref().unwrap().links();
        hold(&links.receiver).store(BLOCK_RELEASED, Ordering::Release);
        run_until_failed(&mut driver, AgentKind::Sender);
        let shutdown = driver.close_network().unwrap();
        let ended = (shutdown.endpoints_retired, shutdown.endpoints_dropped);
        assert_eq!(ended, (1, 0), "after {after}");
    }
}

/// The close reads the reports that no cycle has read (karyos#1585).
#[test]
fn a_close_records_the_failed_halves_that_were_still_unread() {
    for mode in [ThreadingMode::Dedicated, ThreadingMode::SharedNetwork] {
        let (mut driver, endpoint, _) = subscriber(mode, 1);
        let receiver = &driver.net.as_ref().unwrap().links().receiver;
        fail_receive(&driver, endpoint);
        hold(receiver).store(BLOCK_RELEASED, Ordering::Release);
        assert!(records(&driver).is_empty(), "{mode:?}");
        let shutdown = driver.close_network().unwrap();
        assert!(shutdown.agents_stopped && shutdown.failures.is_empty());
        let records = records(&driver);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(endpoint.0), 2], "{mode:?}");
        assert!(records[0].1.contains("no longer"), "{records:?}");
    }
}

/// So does a close that an agent does not stop for in time.
#[test]
fn a_close_with_a_late_agent_records_the_failed_halves_too() {
    let agents = AgentConfig {
        command_budget: 1,
        stop_timeout: Duration::from_millis(1),
        ..AgentConfig::default()
    };
    for mode in [ThreadingMode::Dedicated, ThreadingMode::SharedNetwork] {
        let (mut driver, endpoint, _) = subscriber_with(mode, agents);
        let receiver = &driver.net.as_ref().unwrap().links().receiver;
        fail_receive(&driver, endpoint);
        let gate = hold(receiver);
        let shutdown = driver.close_network().unwrap();
        gate.store(BLOCK_RELEASED, Ordering::Release);
        assert!(!shutdown.late.is_empty(), "{mode:?}");
        assert_eq!(records(&driver).len(), 1, "{mode:?}");
    }
}

/// Reading the reports after an agent has failed allocates nothing, in every
/// mode.
#[test]
fn a_cycle_that_reads_a_report_after_a_failure_allocates_nothing() {
    use karyos_sys::alloc_count::count;

    for mode in MODES {
        let (mut driver, endpoint, _) = subscriber(mode, 8);
        let links = driver.net.as_ref().unwrap().links();
        break_agent(&links.receiver, End::Panic);
        run_until_failed(&mut driver, AgentKind::Receiver);
        let net = driver.net.as_mut().unwrap();
        let (table, links) = net.endpoints_mut();
        let epoch = table
            .capabilities()
            .find_map(|(id, held)| (id == endpoint).then_some(held.epoch))
            .unwrap();
        assert!(links.receiver.post_event(AgentEvent::HalfFailed {
            agent: AgentKind::Receiver,
            endpoint,
            epoch,
            failure: karyos_io::backend::BackendFailure::Os {
                operation: "recv",
                errno: 103,
            },
        }));
        let mut lanes = crate::agents::images::LaneSource::heap();
        let (worked, made) = count(|| net.duty(&mut lanes));
        assert!(worked.is_err(), "{mode:?}");
        assert_eq!(made, 0, "{mode:?}");
        assert!(net.pop_failed_half().is_some(), "{mode:?}");
    }
}

/// The endpoints `driver` has.
fn endpoints(driver: &mut EmbeddedDriver) -> Vec<EndpointId> {
    let (endpoints, _) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.capabilities().map(|(id, _)| id).collect()
}

/// The endpoint of a driver that has one.
fn only_endpoint(driver: &mut EmbeddedDriver) -> EndpointId {
    let endpoints = endpoints(driver);
    assert_eq!(endpoints.len(), 1);
    endpoints[0]
}

/// The kernel destroys the socket of a subscriber, then of its publisher
/// (`ss -K`, `SOCK_DESTROY`): it answers one call of either half with
/// `ECONNABORTED` and unbinds the socket. Data arrives again both times.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_NET_ADMIN and ss: scripts/privileged-test.sh"]
fn privileged_a_destroyed_socket_is_opened_again() {
    assert!(
        std::env::var_os("KARYOS_PRIVILEGED_NET").is_some(),
        "run under scripts/privileged-test.sh"
    );
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        for victim in [1, 0] {
            let side = if victim == 0 { &mut a } else { &mut b };
            let endpoint = only_endpoint(side);
            let (table, _) = side.net.as_mut().unwrap().endpoints_mut();
            let address = table.local_address(endpoint).unwrap();
            let killed = std::process::Command::new("ss")
                .args(["-K", "-u", "-a", "-n", "-H", "src", &address.to_string()])
                .output()
                .unwrap();
            let shown = String::from_utf8_lossy(&killed.stdout).into_owned();
            assert!(
                killed.status.success() && shown.contains(&address.to_string()),
                "{mode:?}: {killed:?}"
            );
            wait_reopened(&mut [&mut a, &mut b], victim, 1);
            delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
            let records = records(if victim == 0 { &a } else { &b });
            assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
            assert!(records[0].1.contains("103"), "{records:?}");
        }
    }
}
