// SPDX-License-Identifier: Apache-2.0

//! A backend with interfaces that the host does not have (karyos#1603): it says
//! which one has an address and through which one a route leaves, and the checks at
//! the add of a channel go by that.

use karyos_client::schedule::{ScheduleOptions, TimedRoute};
use karyos_protocol::channel::EtfDeclaration;

use super::*;
use crate::error::TimedNetworkUnsupported;

const ONE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const TWO: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// On the interface of [`ONE`] too.
const SAME: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
/// On no interface.
const NOWHERE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// A destination on the network of `of`.
fn peer(of: Ipv4Addr) -> Ipv4Addr {
    let [a, b, c, _] = of.octets();
    Ipv4Addr::new(a, b, c, 9)
}

/// Scripted sockets behind the interfaces 41 and 42, which have `etf` leaves or not.
fn owner(etf: bool) -> EmbeddedDriver<HeapTerms, Local> {
    let mut backend = Local::new();
    backend.isolates = true;
    backend.etf = Some(etf);
    backend.device.lock().unwrap().interfaces = vec![
        (ONE.into(), 41),
        (TWO.into(), 42),
        (SAME.into(), 41),
        (Ipv4Addr::UNSPECIFIED.into(), 43),
    ];
    backend.routes = vec![
        (peer(ONE), 41),
        (peer(TWO), 42),
        (Ipv4Addr::new(239, 255, 0, 1), 42),
    ];
    EmbeddedDriver::with_backend(
        config(ThreadingMode::Shared),
        Box::new(SystemClock::new()),
        backend,
    )
    .unwrap()
}

/// A channel with the path `from` and the destination `to` for each of `paths`.
fn paired(paths: [(Ipv4Addr, Ipv4Addr); 2]) -> UdpConfig {
    UdpConfig {
        destination: Destination::PairedPaths {
            endpoints: paths.map(|(_, to)| SocketAddr::from((to, 40_123))).to_vec(),
        },
        interface: None,
        paths: paths
            .map(|(from, _)| Interface::Address(from.into()))
            .to_vec(),
        ..channel(ANY_PORT, true)
    }
}

/// A destination for each path: admitted when each route leaves through the
/// interface of its path, and refused when both leave through one, when one leaves
/// through another, when there is no route, and when a source is of no interface.
#[test]
fn paired_paths_on_interfaces_of_the_backend() {
    let mut driver = owner(false);
    let good = paired([(ONE, peer(ONE)), (TWO, peer(TWO))]);
    driver
        .add_network_publication(aggregate(10, 3, 1), &good)
        .unwrap();
    assert_eq!(driver.network_path_counters(), (0, 0));

    let unknown = DriverError::UnknownInterface {
        interface: NOWHERE.into(),
    };
    for (paths, error) in [
        (
            [(ONE, peer(ONE)), (SAME, peer(ONE))],
            DriverError::UnsupportedChannel,
        ),
        (
            [(ONE, peer(ONE)), (TWO, peer(ONE))],
            DriverError::UnsupportedChannel,
        ),
        (
            [(ONE, peer(TWO)), (TWO, peer(ONE))],
            DriverError::UnsupportedChannel,
        ),
        ([(ONE, peer(ONE)), (NOWHERE, peer(TWO))], unknown),
    ] {
        let added = driver.add_network_publication(aggregate(11, 3, 1), &paired(paths));
        assert_eq!(added.unwrap_err(), error, "{paths:?}");
    }

    // Off Linux an operating system may not know its routes, and no answer passes.
    if !cfg!(target_os = "linux") {
        return;
    }
    let no_route = paired([(ONE, peer(ONE)), (TWO, peer(NOWHERE))]);
    let added = driver.add_network_publication(aggregate(11, 3, 1), &no_route);
    assert_eq!(added.unwrap_err(), DriverError::UnsupportedChannel);
}

/// The unspecified address is on the interface of the backend's route to the
/// group: such a path and one on that interface are not two.
#[test]
fn an_unspecified_path_is_on_the_interface_of_the_route_of_the_backend() {
    let mut driver = owner(false);
    let any = Ipv4Addr::UNSPECIFIED;
    let on = |paths: [Ipv4Addr; 2]| UdpConfig {
        paths: paths.map(|path| Interface::Address(path.into())).to_vec(),
        ..unknown_paths()
    };
    driver
        .add_network_publication(aggregate(10, 3, 1), &on([any, ONE]))
        .unwrap();
    let shared = on([any, TWO]);
    let added = driver.add_network_publication(aggregate(11, 3, 1), &shared);
    assert_eq!(added.unwrap_err(), DriverError::UnsupportedChannel);
    let added = driver.add_network_subscription(11, &shared);
    assert_eq!(added.unwrap_err(), DriverError::UnsupportedChannel);
}

/// Adds a publication on the `etf` route from the address `from`.
fn add_etf(
    driver: &mut EmbeddedDriver<HeapTerms, Local>,
    stream: i32,
    from: Ipv4Addr,
) -> Result<(), DriverError> {
    let on = UdpConfig {
        interface: Some(Interface::Address(from.into())),
        etf: Some(EtfDeclaration {
            priority: 3,
            delta: Duration::from_micros(100),
        }),
        ..channel(SocketAddr::from((peer(ONE), 40_123)), true)
    };
    let mut config = aggregate(stream, 3, 1);
    config.stream.buffer.schedule_capacity = 4;
    let options = ScheduleOptions::default().with_route(TimedRoute::Etf { advance: 500_000 });
    driver
        .add_timed_network_publication(config, &on, None, options)
        .map(drop)
}

/// An `etf` publication from an address of the backend is admitted. A second one
/// with its priority is refused on the same interface only, and one from an address
/// that no interface has is refused.
#[test]
fn an_etf_publication_on_an_interface_of_the_backend() {
    let mut driver = owner(true);
    let refused = |reason| Err(DriverError::TimedNetworkUnsupported { reason });
    assert_eq!(add_etf(&mut driver, 10, ONE), Ok(()));
    assert_eq!(add_etf(&mut driver, 11, TWO), Ok(()));
    assert_eq!(
        add_etf(&mut driver, 12, SAME),
        refused(TimedNetworkUnsupported::EtfPriorityShared)
    );
    assert_eq!(
        add_etf(&mut driver, 13, NOWHERE),
        refused(TimedNetworkUnsupported::EtfDeclarationInvalid)
    );
    // It names no interface, whatever number the backend has for it.
    assert_eq!(
        add_etf(&mut driver, 14, Ipv4Addr::UNSPECIFIED),
        refused(TimedNetworkUnsupported::EtfDeclarationInvalid)
    );
}

/// A backend without the `etf` route refuses it, whatever the host can do.
#[test]
fn an_etf_publication_over_a_backend_without_etf_is_refused() {
    let reason = TimedNetworkUnsupported::EtfUnavailable;
    assert_eq!(
        add_etf(&mut owner(false), 10, ONE),
        Err(DriverError::TimedNetworkUnsupported { reason })
    );
}
