// SPDX-License-Identifier: Apache-2.0

//! A driver over the frozen backend.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use frozen_backend::port::{Network, Port};
use karyos_client::OfferOutcome;
use karyos_driver::embedded::StreamTerms;
use karyos_driver::net::{NetworkConfig, NetworkGuard};
use karyos_driver::{
    AggregateConfig, DriverConfig, DriverError, EmbeddedDriver, LossPolicy, StreamConfig,
    SystemClock,
};
use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode, Role};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

const LIMIT: Duration = Duration::from_secs(30);
const BOUND: Duration = Duration::from_millis(500);
const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const STREAM: i32 = 10;
const SESSION: i32 = 3;
const MESSAGES: u32 = 64;

fn config() -> DriverConfig {
    DriverConfig {
        network: Some(NetworkConfig::default()),
        ..DriverConfig::default()
    }
}

fn channel(to: SocketAddr) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(to),
        interface: Some(Interface::Address(HERE)),
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

fn publication() -> AggregateConfig {
    AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: SESSION,
                stream_id: STREAM,
                claim_deadline: 100,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU) * 4],
    }
}

/// Messages from one driver to another.
fn exchange<T: StreamTerms>(from: &mut EmbeddedDriver<T, Port>, to: &mut EmbeddedDriver<T, Port>) {
    let any = channel(SocketAddr::new(HERE, 0));
    let _ = to.add_network_subscription(STREAM, &any).unwrap();
    let address = to.network_subscription_address(STREAM).unwrap();
    let publication = from
        .add_network_publication(publication(), &channel(address))
        .unwrap();
    let began = Instant::now();
    let image = loop {
        assert!(began.elapsed() < LIMIT, "no image");
        let _ = (from.do_work().unwrap(), to.do_work().unwrap());
        if let Some(image) = to.network_image(STREAM, SESSION) {
            break image;
        }
    };
    let mut reader = to.subscribe_aggregate(&image, Role::Required).unwrap();
    let lane = publication.lane(Lane::ZERO).unwrap();
    let mut lane = from.publication(lane).unwrap();
    let budget = Budget {
        work: 64,
        bytes: 1 << 22,
    };
    let (mut sent, mut seen) = (0, 0);
    while seen < MESSAGES {
        assert!(began.elapsed() < LIMIT, "{seen} of {sent} messages");
        if sent < MESSAGES
            && let Ok(OfferOutcome::Accepted { .. }) = lane.offer(&[7; 1_000])
        {
            sent += 1;
        }
        let _ = (from.do_work().unwrap(), to.do_work().unwrap());
        let _ = reader.poll(|_, _, _| seen += 1, budget);
    }
}

/// The device does not bound its handoffs, so a managed guard is no use over it.
#[test]
fn a_driver_refuses_a_publication_with_a_managed_guard() {
    let clock = Box::new(SystemClock::new());
    let network = Network::default();
    let mut driver = EmbeddedDriver::with_backend(config(), clock, network.port(BOUND)).unwrap();
    let guard = driver.add_managed_guard("managed").unwrap();
    let guarded = NetworkGuard {
        guard,
        messages: 2,
        rate: None,
    };
    let to = channel(SocketAddr::new(HERE, 40_000));
    let added = driver.add_guarded_network_publication(publication(), &to, guarded);
    assert_eq!(added.unwrap_err(), DriverError::ManagedRouteUnsupported);
}

#[test]
fn a_driver_sends_and_receives() {
    let network = Network::default();
    let driver = || {
        let clock = Box::new(SystemClock::new());
        EmbeddedDriver::with_backend(config(), clock, network.port(BOUND)).unwrap()
    };
    exchange(&mut driver(), &mut driver());
}

#[cfg(target_os = "linux")]
#[test]
fn a_driver_with_shared_streams_sends_and_receives() {
    use std::os::unix::fs::DirBuilderExt as _;

    use karyos_driver::admission::{DEFAULT_MAX_TOOLS, IpcConfig};

    let network = Network::default();
    let root = std::env::temp_dir().join(format!("karyos-frozen-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let driver = |name: &str| {
        let dir = root.join(name);
        let mut private = std::fs::DirBuilder::new();
        private.recursive(true).mode(0o700).create(&dir).unwrap();
        let timeout = 5_000_000_000;
        let ipc = IpcConfig {
            dir,
            max_pending_hellos: 2,
            hello_timeout: timeout,
            max_outbound_per_client: 8,
            fetch_deadline: timeout,
            max_exports_per_client: 16,
            max_fetches_per_client: 4,
            max_regions_per_fetch: 4,
            max_fetch_bytes: 1 << 30,
            max_tools: DEFAULT_MAX_TOOLS,
            client_send_buffer: None,
        };
        let clock = Box::new(SystemClock::new());
        EmbeddedDriver::with_ipc_backend(config(), ipc, clock, network.port(BOUND)).unwrap()
    };
    exchange(&mut driver("from"), &mut driver("to"));
    std::fs::remove_dir_all(root).unwrap();
}
