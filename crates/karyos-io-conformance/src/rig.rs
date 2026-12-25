// SPDX-License-Identifier: Apache-2.0

//! A driver over the backend under test, for the cases that need one.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use karyos_client::HeapTerms;
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::diagnostics::ErrorCode;
use karyos_driver::net::{NetworkConfig, NetworkShutdown, NetworkSubscription};
use karyos_driver::{DriverConfig, DriverError, EmbeddedDriver, SystemClock};
use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};

use crate::harness::{Fault, Harness};
use crate::suite::{Body, Case};
use crate::watched::{Seen, Watched};

const MODES: [(ThreadingMode, &str); 3] = [
    (ThreadingMode::Shared, "shared"),
    (ThreadingMode::Dedicated, "dedicated"),
    (ThreadingMode::SharedNetwork, "shared_network"),
];

pub(crate) const STREAM: i32 = 10;

/// The case `name` in each threading mode.
pub(crate) fn each_mode<H>(
    name: &str,
    faults: &[Fault],
    run: Body<H>,
) -> impl Iterator<Item = Case<H>> {
    MODES
        .map(|(mode, called)| Case {
            name: format!("{name}/{called}"),
            mode,
            faults: faults.to_vec(),
            run,
        })
        .into_iter()
}

type Driver<H> = EmbeddedDriver<HeapTerms, Watched<<H as Harness>::Backend>>;
type Shutdown<H> = NetworkShutdown<HeapTerms, Watched<<H as Harness>::Backend>>;

/// A driver over the backend of a harness.
pub(crate) struct Rig<'a, H: Harness> {
    harness: &'a mut H,
    driver: Driver<H>,
    seen: Arc<Seen>,
}

impl<'a, H: Harness> Rig<'a, H> {
    /// A driver without an endpoint, which has polled its backend.
    pub(crate) fn new(harness: &'a mut H, threading: ThreadingMode) -> Result<Self, String> {
        let config = DriverConfig {
            network: Some(NetworkConfig {
                threading,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        };
        let (backend, seen) = Watched::new(harness.backend()?);
        let driver = EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), backend)
            .map_err(|error| format!("the driver does not start: {error}"))?;
        let mut rig = Self {
            harness,
            driver,
            seen,
        };
        rig.until("the driver polls its backend", |rig, _| {
            rig.seen.polls() > 1
        })?;
        Ok(rig)
    }

    /// A driver that only receives, with both halves of its endpoint open.
    pub(crate) fn receiver(
        harness: &'a mut H,
        threading: ThreadingMode,
    ) -> Result<(Self, NetworkSubscription), String> {
        let mut rig = Self::new(harness, threading)?;
        let subscription = rig
            .subscribe(STREAM, 0)
            .map_err(|error| format!("no endpoint: {error}"))?;
        rig.halves(2)?;
        Ok((rig, subscription))
    }

    /// A subscription at `port` of the harness's address; 0 is any port.
    pub(crate) fn subscribe(
        &mut self,
        stream: i32,
        port: u16,
    ) -> Result<NetworkSubscription, DriverError> {
        let address = self.harness.address();
        self.driver.add_network_subscription(
            stream,
            &UdpConfig {
                retransmit_window: None,
                nak_control: Vec::new(),
                linger: None,
                path_skew: None,
                destination: Destination::Unicast(SocketAddr::new(address, port)),
                interface: Some(Interface::Address(address)),
                paths: Vec::new(),
                reliable: true,
                flow_control: None,
                security: Security::Trusted,
                etf: None,
            },
        )
    }

    pub(crate) fn unsubscribe(&mut self, subscription: NetworkSubscription) -> Result<(), String> {
        match self.driver.remove_network_subscription(subscription) {
            Ok(true) => Ok(()),
            Ok(false) => Err("the driver does not know its subscription".to_owned()),
            Err(error) => Err(format!("the subscription does not go: {error}")),
        }
    }

    /// An endpoint beside the one of [`receiver`](Self::receiver):
    /// subscriptions that leave the port open share one, so this names the
    /// ports above it until one is free.
    pub(crate) fn second_endpoint(&mut self) -> Result<(), String> {
        let first = self
            .driver
            .network_subscription_address(STREAM)
            .ok_or("the first endpoint has no address")?;
        let mut refused = "no port is left above the first one".to_owned();
        for port in (first.port()..=u16::MAX).skip(1).take(64) {
            match self.subscribe(STREAM + 1, port) {
                Ok(_) => return self.halves(4),
                Err(error) => refused = error.to_string(),
            }
        }
        Err(format!("no second endpoint: {refused}"))
    }

    /// Waits until the agents have opened `count` halves.
    fn halves(&mut self, count: u64) -> Result<(), String> {
        self.until("the agents open their halves", |rig, _| {
            rig.seen.halves() >= count
        })
    }

    pub(crate) fn cause(&mut self, fault: Fault) -> Result<(), String> {
        self.harness
            .cause(fault)
            .map_err(|error| format!("the harness did not cause \"{fault}\": {error}"))
    }

    /// Fails the TX half of an endpoint, and waits until the driver has seen
    /// it and asks the backend to reset the endpoint.
    pub(crate) fn fail_a_half(&mut self) -> Result<(), String> {
        self.cause(Fault::HalfFails(AgentKind::Sender))?;
        self.until(
            "the driver resets an endpoint whose half failed",
            |rig, _| rig.records(ErrorCode::EndpointHalfFailed) > 0 && rig.seen.resets() > 0,
        )
    }

    /// Makes the receiver agent fail, and waits until the driver says so.
    pub(crate) fn fail_the_receiver(&mut self) -> Result<(), String> {
        self.cause(Fault::AgentFails(AgentKind::Receiver))?;
        self.until("the driver sees the agent that failed", |_, result| {
            matches!(result, Err(DriverError::NetworkAgent { .. }))
        })
    }

    /// How many records of `code` the error log has.
    pub(crate) fn records(&self, code: ErrorCode) -> usize {
        let mut found = 0_usize;
        let _ = self.driver.error_log().scan(&mut 0, |record| {
            if record.code == code as u32 {
                found = found.saturating_add(1);
            }
        });
        found
    }

    /// Duty cycles until `done`, which also gets the result of each one. An
    /// agent that failed does not end this, and any other error does.
    pub(crate) fn until(
        &mut self,
        what: &str,
        mut done: impl FnMut(&Self, &Result<u32, DriverError>) -> bool,
    ) -> Result<(), String> {
        let (began, limit) = (Instant::now(), self.harness.limit());
        loop {
            let result = self.driver.do_work();
            if done(self, &result) {
                return Ok(());
            }
            match result {
                Ok(_) | Err(DriverError::NetworkAgent { .. }) => {}
                Err(error) => return Err(format!("\"{error}\" came before this: {what}")),
            }
            if began.elapsed() >= limit {
                return Err(format!("it did not come to this within {limit:?}: {what}"));
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    /// The driver says once that its backend has ended, logs it once and is in
    /// its terminal state, in which it still runs.
    pub(crate) fn ends(&mut self) -> Result<(), String> {
        self.until("the end of the last port ends the driver", |_, result| {
            *result == Err(DriverError::BackendEnded)
        })?;
        if !self.driver.is_terminal() {
            return Err("the driver is not in its terminal state".to_owned());
        }
        for _ in 0..5 {
            if self.driver.do_work() == Err(DriverError::BackendEnded) {
                return Err("the driver said twice that its backend ended".to_owned());
            }
        }
        match self.records(ErrorCode::BackendEnded) {
            1 => Ok(()),
            logged => Err(format!("{logged} records of the end, not 1")),
        }
    }

    pub(crate) fn close(mut self) -> Result<(Shutdown<H>, Arc<Seen>), String> {
        let shutdown = self
            .driver
            .close_network()
            .ok_or("the driver had no network to close")?;
        Ok((shutdown, self.seen))
    }
}
