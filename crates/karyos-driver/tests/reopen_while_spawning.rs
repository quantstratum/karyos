// SPDX-License-Identifier: Apache-2.0

//! Resets of an endpoint while its process starts other processes
//! (karyos#1573): a child holds a copy of the closed socket until its
//! `exec`, so the port is in use for a moment, and the reset waits for it. A
//! test binary of its own: such a child also takes ports from other tests of
//! the same process.

#![cfg(any(target_os = "linux", target_os = "macos"))]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use karyos_driver::agents::endpoints::{EndpointEvent, Endpoints};
use karyos_driver::agents::{
    AgentConfig, AgentLinks, NetworkAgents, NetworkHalves, network_agents,
};
use karyos_io::backend::driver::EndpointRequest;
use karyos_io::sockets::OsSocket;
use karyos_io::sockets::backend::Sockets;

type Os = Sockets<OsSocket>;

/// Resets of each round. Without the wait about one in three loses the
/// endpoint on Linux, with one thread that starts processes in a loop.
const RESETS: usize = 200;

/// Drives the agents and the table until one event arrives.
fn next_event(
    agents: &mut NetworkAgents<Os>,
    halves: &mut NetworkHalves<Os>,
    links: &AgentLinks<Os>,
    endpoints: &mut Endpoints<Os>,
    start: Instant,
) -> EndpointEvent {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let now = u64::try_from(start.elapsed().as_nanos()).unwrap();
        agents.do_work(halves, now).unwrap();
        let mut event = None;
        endpoints.poll(links, now, |next| event = Some(next), |_| {});
        if let Some(event) = event {
            return event;
        }
    }
    panic!("no event");
}

/// No reset loses the endpoint, and each reopens at the same address.
#[test]
fn no_endpoint_is_lost_while_the_process_starts_others() {
    let config = AgentConfig::default();
    let (mut agents, links) = network_agents::<Os>(config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&config, Os::default());
    let start = Instant::now();
    let any = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let id = endpoints.open(&links, any).unwrap();
    assert_eq!(
        next_event(&mut agents, &mut halves, &links, &mut endpoints, start),
        EndpointEvent::Opened(id)
    );
    let bound = endpoints.local_address(id);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = Command::new("true").status();
                }
            });
        }
        let mut outcomes = Vec::with_capacity(RESETS);
        for _ in 0..RESETS {
            if endpoints.reset(&links, id).is_err() {
                break;
            }
            outcomes.push(next_event(
                &mut agents,
                &mut halves,
                &links,
                &mut endpoints,
                start,
            ));
        }
        // Before the assertions: a failed one would leave the threads.
        stop.store(true, Ordering::Relaxed);
        // `local` is ignored by PartialEq; endpoint and returned are what matter.
        let reopened = EndpointEvent::Reopened {
            endpoint: id,
            returned: 0,
            local: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        };
        assert_eq!(outcomes, vec![reopened; RESETS]);
    });
    assert_eq!(endpoints.local_address(id), bound);
    assert_eq!(endpoints.counters().failed, 0);
}
