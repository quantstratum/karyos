// SPDX-License-Identifier: Apache-2.0

//! The current suite over the frozen backend.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use frozen_backend::port::{Control, Network, Port, Side};
use karyos_driver::agents::AgentKind;
use karyos_io::backend::driver::{Backend, EndpointRequest, TxHalf};
use karyos_io::backend::driver::{ContractVersion, RxHalf, SERVED_CONTRACT, Seat};
use karyos_io::backend::{Authority, Exposure, SenderGate, TxBackend, TxFrame, TxOptions};
use karyos_io::backend::{Commit, FlushRequest, GateDecision, InstanceId, SenderToken};
use karyos_io::backend::{TxQueueConfig, TxReport};
use karyos_io::sockets::ops::{Errno, RecvResult};
use karyos_io_conformance::{Fault, Harness, Outcome, Suite};

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Long enough for an agent to fail meanwhile, on a loaded host too.
const BOUND: Duration = Duration::from_millis(500);

/// Two ports of one network.
#[derive(Default)]
struct Bench {
    network: Network,
    control: Control,
}

impl Harness for Bench {
    type Backend = Port;
    type Peer = Port;

    fn backend(&mut self) -> Result<Port, String> {
        let port = self.network.port(BOUND);
        self.control = port.control();
        Ok(port)
    }

    fn peer(&mut self) -> Result<Port, String> {
        Ok(self.network.port(BOUND))
    }

    fn reaches_peer(&self) -> Result<(), String> {
        Ok(())
    }

    fn address(&self) -> IpAddr {
        HERE
    }

    fn peer_address(&self) -> IpAddr {
        HERE
    }

    fn limit(&self) -> Duration {
        Duration::from_secs(30)
    }

    fn can_cause(&self, fault: Fault) -> Result<(), String> {
        cause(&Control::default(), fault)
    }

    fn cause(&mut self, fault: Fault) -> Result<(), String> {
        cause(&self.control, fault)
    }

    fn work_done(&self) -> bool {
        self.control.work_done()
    }
}

fn side(agent: AgentKind) -> Side {
    match agent {
        AgentKind::Sender => Side::Tx,
        AgentKind::Receiver => Side::Rx,
    }
}

fn cause(control: &Control, fault: Fault) -> Result<(), String> {
    match fault {
        Fault::PortEnds => control.end(),
        Fault::OpenFails => control.fail_open(),
        Fault::MemoryHeld => control.hold(true),
        Fault::MemoryBack => control.hold(false),
        Fault::NoRoom => control.fill(),
        Fault::HalfFails(agent) => control.fail(side(agent)),
        Fault::AgentFails(agent) => {
            control.trap(side(agent), || panic!("the trap of the harness"));
        }
        Fault::LinkDown => control.link(true),
        Fault::LinkUp => control.link(false),
        Fault::WorkWaits => control.give_work(),
        other => return Err(format!("the frozen backend does not know this: {other}")),
    }
    Ok(())
}

/// Every case passes, except those that `expected-not-run.txt` names, and these
/// are not run.
#[test]
fn the_suite_passes() {
    let report = Suite::new(Bench::default).run();
    println!("{report}");
    assert!(report.is_good(), "{report}");
    let expected: BTreeSet<_> = include_str!("../../expected-not-run.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let not_run: BTreeSet<_> = report
        .results
        .iter()
        .filter(|case| matches!(case.outcome, Outcome::NotRun { .. }))
        .map(|case| case.name.as_str())
        .collect();
    assert_eq!(not_run, expected, "not run, and expected: {report}");
}

/// The frozen backend is for the major that the core serves. With a new major a
/// new one takes its place.
#[test]
fn it_is_for_the_major_that_the_core_serves() {
    assert_eq!(Port::CONTRACT, ContractVersion::new(1, 0));
    assert_eq!(Port::CONTRACT.major(), SERVED_CONTRACT.major());
}

struct Permit;

impl SenderGate for Permit {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        let count = u16::try_from(candidate.tokens.len()).unwrap();
        GateDecision::Permit {
            count: count.try_into().unwrap(),
        }
    }
}

/// A receive handle gets the datagrams, and keeps the address after its half and
/// its endpoint. The suite has no case for handles.
#[test]
fn a_receive_handle_outlives_its_half() {
    let mut port = Network::default().port(BOUND);
    let request = EndpointRequest::new((HERE, 0).into());
    let (endpoint, seats) = port.open(&request, InstanceId::FIRST).unwrap();
    let local = seats.capabilities.local;
    let (mut tx, rx) = (seats.tx.open().unwrap(), seats.rx.open().unwrap());
    let mut handle = rx.share_recv().unwrap();

    let route = tx.add_route(local).unwrap();
    let one = 1_u16.try_into().unwrap();
    let queue = TxQueueConfig::new(Authority::FIRST, route, one);
    let queue = tx.open_queue(queue).unwrap();
    let mut frame = tx.claim_tx(queue, 3).unwrap();
    frame.bytes_mut().copy_from_slice(b"one");
    let commit = Commit {
        len: 3,
        token: SenderToken::new(1),
        options: TxOptions::none(),
    };
    let _ = frame.commit(commit).unwrap();
    let request_one = FlushRequest {
        queue,
        max_datagrams: one,
        max_bytes: u32::MAX,
    };
    let outcome = tx.flush(request_one, &mut Permit, &mut TxReport::new());
    assert_eq!(outcome.submitted, 1);

    let mut slab = [0; 32];
    let mut results = [RecvResult::Error(Errno::NOSYS); 2];
    assert_eq!(handle.recv_batch(&mut slab, 16, &mut results), 2);
    let came = RecvResult::Datagram {
        len: 3,
        truncated: None,
        source: Some(local),
    };
    assert_eq!(results, [came, RecvResult::Error(Errno::AGAIN)]);
    assert_eq!(&slab[..3], b"one");

    drop((endpoint, tx, rx));
    let again = EndpointRequest::new(local);
    let second = InstanceId::FIRST.next().unwrap();
    let refused = port.open(&again, second).unwrap_err();
    assert!(refused.address_in_use(), "{refused}");
    drop(handle);
    assert!(port.open(&again, second).is_ok());
}
