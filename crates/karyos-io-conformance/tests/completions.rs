// SPDX-License-Identifier: Apache-2.0

//! The sender asks each TX half for its completions once in a duty cycle, also
//! when it has nothing to send (ADR-0145; karyos#1588). Seen from outside the
//! driver: [`Cable`] counts the calls, and with [`ThreadingMode::Shared`] one
//! [`EmbeddedDriver::do_work`] is one duty cycle of the sender.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use karyos_client::{HeapTerms, OfferOutcome};
use karyos_driver::agents::ThreadingMode;
use karyos_driver::net::NetworkConfig;
use karyos_driver::{
    AggregateConfig, DriverConfig, EmbeddedDriver, LossPolicy, StreamConfig, SystemClock,
};
use karyos_io_conformance::Fault;
use karyos_io_conformance::cable::{Cable, Handle};
use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode, Role};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

type Driver = EmbeddedDriver<HeapTerms, Cable>;

const STREAM: i32 = 10;
const SESSION: i32 = 3;
const CYCLES: u32 = 200;
/// The longest wait for a driver to come to a state.
const LIMIT: Duration = Duration::from_secs(30);

fn driver(cable: Cable) -> Driver {
    let config = DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    };
    EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), cable).unwrap()
}

fn channel(to: SocketAddr) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(to),
        interface: Some(Interface::Address(Cable::address())),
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
        quanta: vec![u64::from(DEFAULT_MTU).saturating_mul(4)],
    }
}

fn subscribe(driver: &mut Driver, stream: i32, port: u16) -> SocketAddr {
    let at = SocketAddr::new(Cable::address(), port);
    let _ = driver
        .add_network_subscription(stream, &channel(at))
        .unwrap();
    driver.network_subscription_address(stream).unwrap()
}

/// Runs `cycle` until `done`.
fn until(what: &str, mut cycle: impl FnMut() -> bool) {
    let began = Instant::now();
    while !cycle() {
        assert!(began.elapsed() < LIMIT, "{what}");
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// One duty cycle of `driver`, in which each of its TX halves is asked once.
fn cycle(driver: &mut Driver, handle: &Handle) {
    let before = handle.completion_polls();
    let _ = driver.do_work().unwrap();
    let once: Vec<u64> = before.iter().map(|calls| calls + 1).collect();
    assert_eq!(handle.completion_polls(), once, "from {before:?}");
}

/// A driver that only receives has nothing to send.
#[test]
fn each_half_of_an_idle_driver_is_asked_once_in_a_cycle() {
    let (cable, _other) = Cable::pair(LIMIT);
    let handle = cable.handle();
    let mut driver = driver(cable);
    let first = subscribe(&mut driver, STREAM, 0);
    let _ = subscribe(&mut driver, STREAM + 1, first.port() + 1);
    until("the sender holds two halves", || {
        let _ = driver.do_work().unwrap();
        handle.completion_polls().len() == 2
    });
    for _ in 0..CYCLES {
        cycle(&mut driver, &handle);
    }
    // Work that waits in a half brings no second call.
    for _ in 0..CYCLES {
        handle.cause(Fault::WorkWaits).unwrap();
        cycle(&mut driver, &handle);
        assert!(handle.work_done());
    }
}

/// Nor does a half that sends get a second call when datagrams came back in the
/// first one, or the half after it none.
#[test]
fn each_half_of_a_sending_driver_is_asked_once_in_a_cycle() {
    let (cable, other) = Cable::pair(LIMIT);
    let handle = cable.handle();
    // Its slots come back only in a call for the completions, which says so.
    let (mut from, mut to) = (driver(cable.like_a_port()), driver(other));
    let address = subscribe(&mut to, STREAM, 0);
    let publication = from
        .add_network_publication(publication(), &channel(address))
        .unwrap();
    until("the sender holds the half that sends", || {
        let _ = from.do_work().unwrap();
        handle.completion_polls().len() == 1
    });
    // The idle half comes after it. The port of the publication is open, so
    // this one names a port of its own.
    let _ = subscribe(&mut from, STREAM + 1, address.port() + 100);
    until("the receiver has an image", || {
        let _ = from.do_work().unwrap();
        let _ = to.do_work().unwrap();
        to.network_image(STREAM, SESSION).is_some()
    });
    assert_eq!(handle.completion_polls().len(), 2);
    let image = to.network_image(STREAM, SESSION).unwrap();
    let mut reader = to.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = from
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let budget = Budget {
        work: 64,
        bytes: 1 << 22,
    };
    let (mut sent, mut seen) = (0, 0);
    until("the messages arrive", || {
        if sent < CYCLES
            && let Ok(OfferOutcome::Accepted { .. }) = lane.offer(&[7; 1_000])
        {
            sent += 1;
        }
        cycle(&mut from, &handle);
        let _ = to.do_work().unwrap();
        let _ = reader.poll(|_, _, _| seen += 1, budget);
        seen == CYCLES
    });
}
