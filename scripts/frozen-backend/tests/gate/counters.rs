// SPDX-License-Identifier: Apache-2.0

//! What the frozen backend counts, beside the datagrams that were carried. The suite
//! cannot compare the two: it does not know what a counter means.

use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::time::Duration;

use frozen_backend::port::{Endpoint, Network, Port, Rx, RxSeat, Tx, TxSeat};
use karyos_io::backend::driver::{Backend, EndpointRequest, Progress, Seat, Seats, TxHalf};
use karyos_io::backend::{
    Authority, Budget, Commit, Exposure, FlushRequest, GateDecision, InstanceId, OpenError,
    RxBackend, RxDatagram, RxDrop, RxHandler, SenderGate, SenderToken, TxBackend, TxFrame,
    TxOptions, TxQueueConfig, TxReport,
};

/// Permits everything.
struct Permit;

impl SenderGate for Permit {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        let count = u16::try_from(candidate.tokens.len()).unwrap();
        GateDecision::Permit {
            count: count.try_into().unwrap(),
        }
    }
}

/// The datagrams that arrived.
#[derive(Default)]
struct Came(u64);

impl RxHandler for Came {
    fn datagram(&mut self, _datagram: RxDatagram<'_>) -> ControlFlow<()> {
        self.0 += 1;
        ControlFlow::Continue(())
    }

    fn dropped(&mut self, _drop: RxDrop) {}
}

/// A port, and what the test saw of its datagrams.
struct Counted {
    port: Port,
    values: [u64; 4],
    sent: u64,
    came: u64,
}

impl Counted {
    fn new() -> Self {
        Self {
            port: Network::default().port(Duration::from_secs(1)),
            values: [0; 4],
            sent: 0,
            came: 0,
        }
    }

    fn open(&mut self, instance: u32) -> (Endpoint, Tx, Rx, SocketAddr) {
        let any = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        let instance = InstanceId::new(instance.try_into().unwrap());
        let (endpoint, seats) = self.port.open(&any, instance).unwrap();
        let local = seats.capabilities.local;
        let (tx, rx) = open(seats);
        (endpoint, tx, rx, local)
    }

    /// Sends `count` datagrams to `to`, which is the address of `rx`, and leaves
    /// `left` more in the queue.
    fn send(&mut self, tx: &mut Tx, rx: &mut Rx, to: SocketAddr, count: u16, left: u16) {
        let route = tx.add_route(to).unwrap();
        let all = (count + left).try_into().unwrap();
        let queue = TxQueueConfig::new(Authority::FIRST, route, all);
        let queue = tx.open_queue(queue).unwrap();
        for _ in 0..count + left {
            let mut frame = tx.claim_tx(queue, 1).unwrap();
            frame.bytes_mut().copy_from_slice(b"1");
            let commit = Commit {
                len: 1,
                token: SenderToken::new(1),
                options: TxOptions::none(),
            };
            let _ = frame.commit(commit).unwrap();
        }
        let request = FlushRequest {
            queue,
            max_datagrams: count.try_into().unwrap(),
            max_bytes: u32::MAX,
        };
        let outcome = tx.flush(request, &mut Permit, &mut TxReport::new());
        assert_eq!(outcome.submitted, count);
        self.sent += u64::from(outcome.submitted);
        let mut came = Came::default();
        let _ = rx.poll_rx(Budget::new(256, 1 << 20, 256), &mut came);
        assert_eq!(came.0, u64::from(count));
        self.came += came.0;
    }

    /// The totals are what was carried, however often they are read, and `waiting`
    /// datagrams wait.
    fn holds(&mut self, waiting: u64) {
        for _ in 0..2 {
            self.port.read_backend_counters(&mut self.values);
            assert_eq!(self.values, [self.sent, self.came, waiting, 0]);
        }
    }

    fn done(&mut self, mut step: impl FnMut(&mut Port, &mut TxReport) -> Progress) {
        while step(&mut self.port, &mut TxReport::new()) != Progress::Done {}
        self.holds(0);
    }
}

fn open(seats: Seats<Port>) -> (Tx, Rx) {
    (seats.tx.open().unwrap(), seats.rx.open().unwrap())
}

/// Each half counts once: through a reset, a retirement, a refused join and a drop,
/// and what waited goes with its half.
#[test]
fn the_totals_are_the_datagrams_that_were_carried() {
    let mut counted = Counted::new();
    counted.holds(0);
    let (mut endpoint, mut tx, mut rx, local) = counted.open(1);
    counted.send(&mut tx, &mut rx, local, 3, 2);
    counted.holds(2);

    let backs = (TxSeat::close(tx), RxSeat::close(rx));
    counted.holds(0);
    counted.port.join(&mut endpoint, backs.0, backs.1).unwrap();
    counted.done(|port, report| port.reset(&mut endpoint, report).unwrap());
    let again = EndpointRequest::new(local);
    let seats = counted.port.reopen(&mut endpoint, &again).unwrap();
    let (mut tx, mut rx) = open(seats);
    counted.send(&mut tx, &mut rx, local, 4, 1);
    counted.holds(1);

    // The halves of two endpoints do not join, and both have counted.
    let (other, mut other_tx, mut other_rx, there) = counted.open(2);
    counted.send(&mut other_tx, &mut other_rx, there, 5, 3);
    counted.holds(4);
    let mixed = (TxSeat::close(other_tx), RxSeat::close(rx));
    counted.holds(1);
    let refused = counted.port.join(&mut endpoint, mixed.0, mixed.1);
    assert_eq!(refused, Err(OpenError::HalvesNotJoined));
    counted.holds(1);
    // A drop without a close, and a half that outlives its endpoint.
    drop((endpoint, other));
    counted.holds(1);
    drop(tx);
    counted.holds(0);
    drop(other_rx);
    counted.holds(0);

    let (mut endpoint, mut tx, mut rx, local) = counted.open(3);
    counted.send(&mut tx, &mut rx, local, 6, 0);
    let backs = (TxSeat::close(tx), RxSeat::close(rx));
    counted.port.join(&mut endpoint, backs.0, backs.1).unwrap();
    counted.done(|port, report| port.retire(&mut endpoint, report).unwrap());
    // A seat that no agent opens has counted nothing.
    let any = EndpointRequest::new(local);
    drop(endpoint);
    let last = InstanceId::new(4.try_into().unwrap());
    drop(counted.port.open(&any, last).unwrap());
    counted.holds(0);
    assert_eq!((counted.sent, counted.came), (18, 18));
}
