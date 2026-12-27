// SPDX-License-Identifier: Apache-2.0

//! A backend outside the workspace, written for a version of the contract
//! that its user chooses, for scripts/check-backend-contract.sh
//! (karyos#1673). It is sockets behind a type of its own.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use karyos_driver::net::{DefaultBackend, NetworkConfig};
use karyos_driver::{DriverConfig, EmbeddedDriver, SystemClock};
use karyos_io::backend::driver::{
    Backend, ContractVersion, EndpointRequest, Progress, RxBack, SERVED_CONTRACT, Seats, TxBack,
};
use karyos_io::backend::{InstanceId, OpenError, TxReport};
use karyos_io_conformance::{Fault, Harness, Suite};

/// Written for the served version with `MAJOR` and `MINOR` added.
#[derive(Default)]
pub struct Above<const MAJOR: u32, const MINOR: u32>(DefaultBackend);

fn seats<const MAJOR: u32, const MINOR: u32>(
    seats: Seats<DefaultBackend>,
) -> Seats<Above<MAJOR, MINOR>> {
    Seats {
        tx: seats.tx,
        rx: seats.rx,
        capabilities: seats.capabilities,
    }
}

impl<const MAJOR: u32, const MINOR: u32> Backend for Above<MAJOR, MINOR> {
    const CONTRACT: ContractVersion = ContractVersion::new(
        SERVED_CONTRACT.major() + MAJOR,
        SERVED_CONTRACT.minor() + MINOR,
    );

    type Endpoint = <DefaultBackend as Backend>::Endpoint;
    type TxSeat = <DefaultBackend as Backend>::TxSeat;
    type RxSeat = <DefaultBackend as Backend>::RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Self::Endpoint, Seats<Self>), OpenError> {
        let (endpoint, made) = self.0.open(request, instance)?;
        Ok((endpoint, seats(made)))
    }

    fn join(
        &mut self,
        endpoint: &mut Self::Endpoint,
        tx: TxBack<Self>,
        rx: RxBack<Self>,
    ) -> Result<(), OpenError> {
        self.0.join(endpoint, tx, rx)
    }

    fn reset(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.0.reset(endpoint, report)
    }

    fn reopen(
        &mut self,
        endpoint: &mut Self::Endpoint,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        self.0.reopen(endpoint, request).map(seats)
    }

    fn retire(
        &mut self,
        endpoint: &mut Self::Endpoint,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.0.retire(endpoint, report)
    }
}

/// Starts a driver over `B`.
pub fn driver<B: Backend + Default>() {
    let config = DriverConfig {
        network: Some(NetworkConfig::default()),
        ..DriverConfig::default()
    };
    let clock = Box::new(SystemClock::new());
    let driver = EmbeddedDriver::with_backend(config, clock, B::default());
    drop(driver.expect("a driver over a backend that fits"));
}

/// A backend under test `B` with the peer `P`.
pub struct Pair<B, P>(std::marker::PhantomData<(B, P)>);

impl<B, P> Harness for Pair<B, P>
where
    B: Backend + Default + Send,
    P: Backend + Default + Send,
{
    type Backend = B;
    type Peer = P;

    fn backend(&mut self) -> Result<B, String> {
        Ok(B::default())
    }

    fn peer(&mut self) -> Result<P, String> {
        Ok(P::default())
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

    fn can_cause(&self, _: Fault) -> Result<(), String> {
        Err("not here".to_owned())
    }

    fn cause(&mut self, _: Fault) -> Result<(), String> {
        Err("not here".to_owned())
    }
}

/// Makes the suite over `B` with the peer `P`.
pub fn suite<B, P>()
where
    B: Backend + Default + Send,
    P: Backend + Default + Send,
{
    let suite = Suite::new(|| Pair::<B, P>(std::marker::PhantomData));
    assert_ne!(suite.names().count(), 0);
}
