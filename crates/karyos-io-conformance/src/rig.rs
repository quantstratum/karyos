// SPDX-License-Identifier: Apache-2.0

//! A driver over the backend under test, for the cases that need one.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use karyos_client::HeapTerms;
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::diagnostics::ErrorCode;
use karyos_driver::net::{NetworkConfig, NetworkShutdown, NetworkSubscription};
use karyos_driver::{DriverConfig, DriverError, EmbeddedDriver, SystemClock};
use karyos_io::backend::driver::Backend;
use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};

use crate::harness::{Fault, Harness, Need};
use crate::step::step;
use crate::suite::{Body, Case, InMode};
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
    needs: &[Need],
    run: InMode<H>,
) -> impl Iterator<Item = Case<H>> {
    MODES
        .map(|(mode, called)| Case {
            name: format!("{name}/{called}"),
            needs: needs.to_vec(),
            run: Body::Driver(mode, run),
        })
        .into_iter()
}

pub(crate) type Driver<B> = EmbeddedDriver<HeapTerms, Watched<B>>;
type Shutdown<B> = NetworkShutdown<HeapTerms, Watched<B>>;

/// Causes `fault`, or says that the harness did not.
pub(crate) fn cause<H: Harness>(harness: &mut H, fault: Fault) -> Result<(), String> {
    harness
        .cause(fault)
        .map_err(|error| format!("the harness did not cause \"{fault}\": {error}"))
}

/// A wait that failed. The drop of a driver can wait too, before anybody gets
/// the error, so it is the last step.
pub(crate) fn failed(error: String) -> Result<(), String> {
    step(&error);
    Err(error)
}

/// A driver over one of the two backends of a harness.
pub(crate) struct Rig<B: Backend> {
    pub(crate) driver: Driver<B>,
    pub(crate) seen: Arc<Seen>,
    address: IpAddr,
    limit: Duration,
    /// The error of a duty cycle in which something else was waited for: the
    /// driver tells it once, so the next cycle that is asked for gives it.
    untold: Option<DriverError>,
}

impl<B: Backend> Rig<B> {
    /// A driver without an endpoint, which has polled its backend. `bound` is
    /// the detach bound of a backend that has none.
    pub(crate) fn new(
        backend: B,
        address: IpAddr,
        limit: Duration,
        threading: ThreadingMode,
        bound: Option<Duration>,
    ) -> Result<Self, String> {
        let mut network = NetworkConfig {
            threading,
            ..NetworkConfig::default()
        };
        // An agent that is slow to stop is no fault of the backend: on a loaded host its
        // thread may not run for longer than the default.
        network.agents.stop_timeout = limit;
        let config = DriverConfig {
            network: Some(network),
            ..DriverConfig::default()
        };
        let (backend, seen) = Watched::new(backend, bound);
        let driver = EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), backend)
            .map_err(|error| format!("the driver does not start: {error}"))?;
        let mut rig = Self {
            driver,
            seen,
            address,
            limit,
            untold: None,
        };
        rig.until("the driver polls its backend", |rig, _| {
            rig.seen.polls() > 1
        })?;
        Ok(rig)
    }

    /// A subscription at `port` of the harness's address; 0 is any port.
    pub(crate) fn subscribe(
        &mut self,
        stream: i32,
        port: u16,
    ) -> Result<NetworkSubscription, DriverError> {
        let address = self.address;
        self.driver
            .add_network_subscription(stream, &channel(address, SocketAddr::new(address, port)))
    }

    pub(crate) fn unsubscribe(&mut self, subscription: NetworkSubscription) -> Result<(), String> {
        match self.driver.remove_network_subscription(subscription) {
            Ok(true) => Ok(()),
            Ok(false) => Err("the driver does not know its subscription".to_owned()),
            Err(error) => Err(format!("the subscription does not go: {error}")),
        }
    }

    /// An endpoint beside the one of [`receiver`].
    pub(crate) fn second_endpoint(&mut self) -> Result<(), String> {
        let _ = self.beside(STREAM, STREAM + 1)?;
        self.halves(4)
    }

    /// A subscription to `stream` with an endpoint beside the one of `first`:
    /// subscriptions that leave the port open share one, so this names the port.
    pub(crate) fn beside(
        &mut self,
        first: i32,
        stream: i32,
    ) -> Result<NetworkSubscription, String> {
        let first = self
            .driver
            .network_subscription_address(first)
            .ok_or("the first endpoint has no address")?;
        beside(first.port(), |port| {
            self.subscribe(stream, port)
                .map_err(|error| error.to_string())
        })
    }

    pub(crate) const fn address(&self) -> IpAddr {
        self.address
    }

    pub(crate) const fn limit(&self) -> Duration {
        self.limit
    }

    /// Waits until the agents have opened `count` halves.
    pub(crate) fn halves(&mut self, count: u64) -> Result<(), String> {
        self.until("the agents open their halves", |rig, _| {
            rig.seen.halves() >= count
        })
    }

    /// Fails the TX half of an endpoint, and waits until the driver has seen
    /// it and asks the backend to reset the endpoint.
    pub(crate) fn fail_a_half<H: Harness>(&mut self, harness: &mut H) -> Result<(), String> {
        cause(harness, Fault::HalfFails(AgentKind::Sender))?;
        self.until(
            "the driver resets an endpoint whose half failed",
            |rig, _| rig.records(ErrorCode::EndpointHalfFailed) > 0 && rig.seen.resets() > 0,
        )
    }

    /// Makes the receiver agent fail, and waits until the driver says so.
    pub(crate) fn fail_the_receiver<H: Harness>(&mut self, harness: &mut H) -> Result<(), String> {
        cause(harness, Fault::AgentFails(AgentKind::Receiver))?;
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

    /// One duty cycle, or the error that an earlier one has left.
    pub(crate) fn work(&mut self) -> Result<u32, DriverError> {
        match self.untold.take() {
            Some(error) => Err(error),
            None => self.driver.do_work(),
        }
    }

    /// Duty cycles until `done`, which also gets the result of each one. An
    /// agent that failed does not end this, and any other error does. One that
    /// comes in the cycle of `done` is kept for the next [`work`](Self::work).
    pub(crate) fn until(
        &mut self,
        what: &str,
        mut done: impl FnMut(&Self, &Result<u32, DriverError>) -> bool,
    ) -> Result<(), String> {
        let (began, limit) = (Instant::now(), self.limit);
        step(what);
        loop {
            let result = self.work();
            if done(self, &result) {
                self.untold = result
                    .err()
                    .filter(|error| !matches!(error, DriverError::NetworkAgent { .. }));
                return Ok(());
            }
            match result {
                Ok(_) | Err(DriverError::NetworkAgent { .. }) => {}
                Err(error) => return failed(format!("\"{error}\" came before this: {what}")),
            }
            if began.elapsed() >= limit {
                return failed(format!("it did not come to this within {limit:?}: {what}"));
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
        self.untold = None;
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

    /// Closes the driver, whose endpoints all retire.
    pub(crate) fn retires(self) -> Result<(), String> {
        let (shutdown, _) = self.close()?;
        let clean = shutdown.agents_stopped
            && shutdown.failures.is_empty()
            && shutdown.endpoints_retired > 0
            && shutdown.endpoints_dropped == 0;
        if clean {
            Ok(())
        } else {
            Err(format!("the driver did not close cleanly: {shutdown:?}"))
        }
    }

    /// A reset or a retirement past its bound was asked again first.
    pub(crate) fn waited(&self) -> Result<(), String> {
        waited(&self.seen)
    }

    /// Closes the driver, unless an error is left that nobody was told.
    pub(crate) fn close(mut self) -> Result<(Shutdown<B>, Arc<Seen>), String> {
        if let Some(error) = &self.untold {
            return Err(format!("a duty cycle failed: {error}"));
        }
        step("the stop of the driver");
        let shutdown = self
            .driver
            .close_network()
            .ok_or("the driver had no network to close")?;
        Ok((shutdown, self.seen))
    }
}

/// A reliable unicast channel to `to` over the interface with the address
/// `local`.
pub(crate) fn channel(local: IpAddr, to: SocketAddr) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(to),
        interface: Some(Interface::Address(local)),
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

/// The backend says that it waits before it says that its bound has passed.
pub(crate) fn waited(seen: &Seen) -> Result<(), String> {
    if seen.waits() == 0 {
        return Err("the bound passed without a wait: no step answered NotYet".to_owned());
    }
    Ok(())
}

/// A driver over the backend under test.
pub(crate) fn rig<H: Harness>(
    harness: &mut H,
    mode: ThreadingMode,
) -> Result<Rig<H::Backend>, String> {
    let backend = harness.backend()?;
    Rig::new(backend, harness.address(), harness.limit(), mode, None)
}

/// A driver over the peer.
pub(crate) fn peer<H: Harness>(
    harness: &mut H,
    mode: ThreadingMode,
) -> Result<Rig<H::Peer>, String> {
    let backend = harness.peer()?;
    Rig::new(backend, harness.peer_address(), harness.limit(), mode, None)
}

/// [`rig`] with a subscription, and both halves of its endpoint open.
pub(crate) fn receiver<H: Harness>(
    harness: &mut H,
    mode: ThreadingMode,
) -> Result<(Rig<H::Backend>, NetworkSubscription), String> {
    let mut rig = rig(harness, mode)?;
    let subscription = rig
        .subscribe(STREAM, 0)
        .map_err(|error| format!("no endpoint: {error}"))?;
    rig.halves(2)?;
    Ok((rig, subscription))
}

/// Opens a second endpoint with `open` at a port near `first`, the one of the first
/// endpoint: at one of the next ports above it, or else of those below it. The
/// backend chose `first`, which can be the last port there is.
///
/// # Errors
///
/// The last refusal, when no port opens.
pub(crate) fn beside<T>(
    first: u16,
    open: impl FnMut(u16) -> Result<T, String>,
) -> Result<T, String> {
    /// Ports that are tried on each side.
    const NEAR: usize = 64;
    let above = (first..=u16::MAX).skip(1).take(NEAR);
    // Port 0 is no port: it asks for any.
    let below = (1..first).rev().take(NEAR);
    let mut refused = "there is no other port".to_owned();
    above
        .chain(below)
        .map(open)
        .find_map(|opened| opened.map_err(|error| refused = error).ok())
        .ok_or_else(|| format!("no second endpoint: {refused}"))
}

#[cfg(test)]
mod tests {
    use karyos_io::backend::InstanceId;
    use karyos_io::backend::driver::EndpointRequest;
    use karyos_sys::counters::{CellRead, TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE};

    use super::*;
    use crate::cable::Cable;

    /// The wrapper hides no counter of the backend: the driver shows each one, with
    /// what the cable has counted.
    #[test]
    fn a_driver_shows_the_counters_of_the_cable() -> Result<(), String> {
        let (cable, _other) = Cable::pair(Duration::from_secs(1));
        let limit = Duration::from_secs(60);
        let mut rig = Rig::new(cable, Cable::address(), limit, ThreadingMode::Shared, None)?;
        let _ = rig
            .subscribe(STREAM, 0)
            .map_err(|error| error.to_string())?;
        rig.halves(2)?;
        let wanted = [
            (TYPE_BACKEND_EVENT, "datagrams sent", 0),
            (TYPE_BACKEND_EVENT, "datagrams received", 0),
            (TYPE_BACKEND_GAUGE, "endpoints open", 1),
            (TYPE_BACKEND_GAUGE, "counts overflowed", 0),
        ]
        .map(|(type_id, name, value)| (type_id, name.to_owned(), value));
        rig.until("the driver shows the counters", |rig, _| {
            let reader = rig.driver.counters();
            let shown: Vec<_> = (0..reader.capacity())
                .filter_map(|index| match reader.read(index) {
                    CellRead::Allocated {
                        metadata, value, ..
                    } => {
                        let name = String::from_utf8_lossy(metadata.label()).into_owned();
                        Some((metadata.type_id, name, value))
                    }
                    _ => None,
                })
                .filter(|(type_id, ..)| [TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE].contains(type_id))
                .collect();
            shown == wanted
        })?;
        rig.retires()
    }

    /// The first endpoint has the last port, or the last but one while the last is
    /// taken.
    #[test]
    fn a_second_endpoint_opens_beside_the_last_port() -> Result<(), String> {
        for (first, taken) in [(u16::MAX, None), (u16::MAX - 1, Some(u16::MAX))] {
            let (cable, mut other) = Cable::pair(Duration::from_secs(1));
            let _taken = taken
                .map(|port| {
                    let request = EndpointRequest::new(SocketAddr::new(Cable::address(), port));
                    other.open(&request, InstanceId::FIRST)
                })
                .transpose()
                .map_err(|error| error.to_string())?;
            let limit = Duration::from_secs(60);
            let mut rig = Rig::new(cable, Cable::address(), limit, ThreadingMode::Shared, None)?;
            let _ = rig
                .subscribe(STREAM, first)
                .map_err(|error| error.to_string())?;
            let _ = rig.beside(STREAM, STREAM + 1)?;
            let second = rig.driver.network_subscription_address(STREAM + 1);
            assert_eq!(second.map(|address| address.port()), Some(first - 1));
            rig.halves(4)?;
            rig.retires()?;
        }
        Ok(())
    }

    /// No port opens without room for one more endpoint: the search ends with the
    /// last refusal.
    #[test]
    fn a_refused_second_endpoint_says_why() -> Result<(), String> {
        let (cable, _other) = Cable::pair(Duration::from_secs(1));
        let handle = cable.handle();
        let limit = Duration::from_secs(60);
        let mut rig = Rig::new(cable, Cable::address(), limit, ThreadingMode::Shared, None)?;
        let _ = rig
            .subscribe(STREAM, u16::MAX)
            .map_err(|error| error.to_string())?;
        handle.cause(Fault::NoRoom)?;
        let refused = rig.beside(STREAM, STREAM + 1).err();
        let why = format!("no second endpoint: {}", DriverError::NetworkEndpoint);
        assert_eq!(refused, Some(why));
        rig.halves(2)?;
        rig.retires()
    }

    /// The backend ends in the cycle of another wait, and nothing asks for one more
    /// cycle: the close tells it. After [`Rig::ends`] there is nothing to tell.
    #[test]
    fn a_close_tells_the_error_that_is_left() -> Result<(), String> {
        for (mode, called) in MODES {
            for expected in [false, true] {
                let (cable, _other) = Cable::pair(Duration::from_secs(1));
                let handle = cable.handle();
                let limit = Duration::from_secs(60);
                let mut rig = Rig::new(cable, Cable::address(), limit, mode, None)?;
                handle.cause(Fault::PortEnds)?;
                rig.until("a cycle fails", |_, result| result.is_err())?;
                if expected {
                    rig.ends()?;
                }
                let told = rig.close().err();
                let left = told
                    .as_ref()
                    .is_some_and(|error| error.contains("nothing left to serve"));
                assert_eq!(left, !expected, "{called}: {told:?}");
                assert_eq!(told.is_none(), expected, "{called}: {told:?}");
            }
        }
        Ok(())
    }
}
