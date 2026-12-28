// SPDX-License-Identifier: Apache-2.0

//! The suite over the operating system's sockets, a backend that nobody wrote
//! for it: what needs no fault passes, and the rest is not run.

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use karyos_driver::net::DefaultBackend;
use karyos_io_conformance::{Fault, Harness, Outcome, Suite};

struct Sockets;

impl Harness for Sockets {
    type Backend = DefaultBackend;
    type Peer = DefaultBackend;

    fn backend(&mut self) -> Result<DefaultBackend, String> {
        Ok(DefaultBackend::default())
    }

    fn peer(&mut self) -> Result<DefaultBackend, String> {
        Ok(DefaultBackend::default())
    }

    fn reaches_peer(&self) -> Result<(), String> {
        Ok(())
    }

    fn address(&self) -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn peer_address(&self) -> IpAddr {
        self.address()
    }

    fn limit(&self) -> Duration {
        Duration::from_secs(30)
    }

    fn can_cause(&self, _fault: Fault) -> Result<(), String> {
        Err("sockets have no such fault to cause".to_owned())
    }

    fn cause(&mut self, fault: Fault) -> Result<(), String> {
        Err(format!("no way to cause this: {fault}"))
    }
}

#[test]
fn the_sockets_pass_what_needs_no_fault() {
    let report = Suite::new(|| Sockets).run();
    assert!(report.is_good(), "{report}");
    let passed = |name: &str| {
        name.starts_with("driver_exchanges")
            || name.starts_with("late_")
            || name.starts_with("seats_")
            || name.starts_with("counters_")
            || name.starts_with("managed_guards_")
            || (name.starts_with("halves_")
                && !name.starts_with("halves_wait_for")
                && name != "halves_open_again_without_room_for_another"
                && name != "halves_go_on_while_another_endpoint_waits")
    };
    for result in &report.results {
        let wanted = passed(&result.name);
        assert_eq!(result.outcome == Outcome::Passed, wanted, "{report}");
    }
}
