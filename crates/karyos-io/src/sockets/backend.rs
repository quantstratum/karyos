// SPDX-License-Identifier: Apache-2.0

//! The sockets backend as the driver's [`Backend`] (`quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`;
//! karyos#1566), over the endpoint of [`endpoint`](super::endpoint).
//!
//! The halves of a sockets endpoint are `Send`, so each is its own seat and
//! its own way back: opening and closing a seat does nothing. Each is in a
//! box, made on the conductor's thread when the endpoint opens or opens
//! again, so the agent only moves a pointer. A reset and a
//! retirement never wait, so they never answer [`Progress::NotYet`].

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use super::endpoint::{
    Retired, SocketsConfig, SocketsEndpoint, SocketsRx, SocketsTx, SplitFailure,
};
use super::ops::SocketOps;
use crate::backend::driver::{Backend, ContractVersion, EndpointRequest, Progress, Seat, Seats};
use crate::backend::{BackendEpoch, InstanceId, OpenError, TxReport};

/// The sockets backend: `make` gives the socket of each new endpoint,
/// unopened. The default is the operating system's socket.
///
/// An endpoint with a timed route ([`EndpointRequest::etf_route`]) sets
/// `SO_REUSEPORT` before it binds. So [`Backend::open`] with such a route
/// succeeds at an address that an older half with one still uses. On Linux the
/// same holds for two multicast endpoints ([`EndpointRequest::multicast`]),
/// which set `SO_REUSEADDR`. Any other endpoint is refused there.
pub struct Sockets<O, F = fn() -> O>
where
    F: FnMut() -> O,
{
    config: SocketsConfig,
    make: F,
}

impl<O: SocketOps, F: FnMut() -> O> Sockets<O, F> {
    /// A backend whose endpoints take from `config` everything that an
    /// [`EndpointRequest`] does not name. The fields that it names, the local
    /// address among them, are ignored here.
    #[must_use]
    pub const fn new(config: SocketsConfig, make: F) -> Self {
        Self { config, make }
    }

    /// The configuration of the endpoint `request` asks for.
    fn endpoint_config(&self, request: &EndpointRequest) -> SocketsConfig {
        SocketsConfig {
            local: request.local,
            multicast: request.multicast,
            group_tx: request.group_tx,
            etf_route: request.etf_route,
            device: request.device,
            tx_slots: request.tx_slots,
            max_queues: request.max_queues,
            max_routes: request.max_routes,
            require: request.require,
            ..self.config
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Default for Sockets<super::OsSocket> {
    /// The operating system's sockets with the provisional defaults of
    /// [`SocketsConfig::new`].
    fn default() -> Self {
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        Self::new(SocketsConfig::new(any), super::OsSocket::new)
    }
}

impl<O, F: FnMut() -> O> fmt::Debug for Sockets<O, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sockets")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// What the conductor keeps of a sockets endpoint: which halves are out, or
/// the endpoint once they are joined.
#[derive(Debug)]
pub struct SocketsHeld<O: SocketOps> {
    instance: InstanceId,
    epoch: BackendEpoch,
    /// `None` while the halves are out.
    joined: Option<SocketsEndpoint<O>>,
}

impl<O: SocketOps> SocketsHeld<O> {
    fn joined(&mut self) -> Result<&mut SocketsEndpoint<O>, OpenError> {
        self.joined.as_mut().ok_or(OpenError::HalvesNotJoined)
    }
}

impl<O, F> Backend for Sockets<O, F>
where
    O: SocketOps + Send + 'static,
    F: FnMut() -> O + 'static,
{
    const CONTRACT: ContractVersion = ContractVersion::new(1, 1);

    type Endpoint = SocketsHeld<O>;
    type TxSeat = Box<SocketsTx<O>>;
    type RxSeat = Box<SocketsRx<O>>;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(SocketsHeld<O>, Seats<Self>), OpenError> {
        let config = self.endpoint_config(request);
        let endpoint = SocketsEndpoint::open(&config, instance, (self.make)())?;
        let mut held = SocketsHeld {
            instance,
            epoch: endpoint.capabilities().epoch,
            joined: Some(endpoint),
        };
        // A refused split drops the endpoint, which closes its socket.
        let seats = split(&mut held)?;
        Ok((held, seats))
    }

    fn join(
        &mut self,
        endpoint: &mut SocketsHeld<O>,
        tx: Box<SocketsTx<O>>,
        rx: Box<SocketsRx<O>>,
    ) -> Result<(), OpenError> {
        let named = (tx.capabilities().instance, tx.capabilities().epoch);
        if endpoint.joined.is_some() || named != (endpoint.instance, endpoint.epoch) {
            return Err(OpenError::HalvesNotJoined);
        }
        let joined = SocketsEndpoint::join(*tx, *rx).map_err(|_| OpenError::HalvesNotJoined)?;
        endpoint.joined = Some(joined);
        Ok(())
    }

    fn reset(
        &mut self,
        endpoint: &mut SocketsHeld<O>,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        let outcome = endpoint.joined()?.reset(report);
        Ok(if outcome.more || outcome.report_not_empty {
            Progress::More
        } else {
            Progress::Done
        })
    }

    fn reopen(
        &mut self,
        endpoint: &mut SocketsHeld<O>,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        let config = self.endpoint_config(request);
        endpoint.epoch = endpoint.joined()?.reopen(&config)?.epoch;
        split(endpoint)
    }

    fn retire(
        &mut self,
        endpoint: &mut SocketsHeld<O>,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        match endpoint.joined()?.retire(report) {
            Retired::More { .. } | Retired::ReportNotEmpty => Ok(Progress::More),
            Retired::Complete { .. } => Ok(Progress::Done),
            Retired::ResetIncomplete => Err(OpenError::ResetIncomplete),
        }
    }

    fn isolates_paths(&self) -> bool {
        O::isolates_paths()
    }

    fn owns_address(&self, address: std::net::IpAddr) -> bool {
        O::owns_address(address)
    }

    fn interface_index(&self, address: std::net::IpAddr) -> Option<u32> {
        O::interface_index(address)
    }

    fn on_interface(
        &self,
        interface: u32,
        address: std::net::IpAddr,
    ) -> Option<crate::backend::driver::OnInterface> {
        O::on_interface(interface, address)
    }

    fn has_address(&self, interface: u32) -> Option<bool> {
        O::has_address(interface)
    }

    fn route_interface(&self, target: std::net::IpAddr) -> Option<u32> {
        O::route_interface(target)
    }

    fn etf_supported(&self) -> bool {
        O::etf_supported()
    }

    fn supports_managed_guards(&self) -> bool {
        O::bounds_handoffs()
    }
}

/// Splits the joined endpoint into its seats. A refused split leaves it
/// joined.
fn split<O, F>(held: &mut SocketsHeld<O>) -> Result<Seats<Sockets<O, F>>, OpenError>
where
    O: SocketOps + Send + 'static,
    F: FnMut() -> O + 'static,
{
    let endpoint = held.joined.take().ok_or(OpenError::HalvesNotJoined)?;
    let capabilities = *endpoint.capabilities();
    match endpoint.split() {
        Ok((tx, rx)) => Ok(Seats {
            tx: Box::new(tx),
            rx: Box::new(rx),
            capabilities,
        }),
        Err(refused) => {
            held.joined = Some(refused.endpoint);
            Err(match refused.error {
                SplitFailure::Closed => OpenError::ResetIncomplete,
                SplitFailure::Retired => OpenError::Retired,
                SplitFailure::Os { errno } => OpenError::Os {
                    operation: "dup",
                    errno,
                },
            })
        }
    }
}

impl<O: SocketOps + Send + 'static> Seat for Box<SocketsTx<O>> {
    type Half = Self;
    type Back = Self;

    fn open(self) -> Result<Self, OpenError> {
        Ok(self)
    }

    fn close(half: Self) -> Self {
        half
    }
}

impl<O: SocketOps + Send + 'static> Seat for Box<SocketsRx<O>> {
    type Half = Self;
    type Back = Self;

    fn open(self) -> Result<Self, OpenError> {
        Ok(self)
    }

    fn close(half: Self) -> Self {
        half
    }
}
