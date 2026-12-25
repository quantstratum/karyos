// SPDX-License-Identifier: Apache-2.0

//! The sockets halves through [`TxHalf`] and [`RxHalf`] over the scripted
//! socket (karyos#1566): each call reaches the socket or the core. Three
//! calls have a default that refuses, so an `impl` without them compiles;
//! only these tests notice.

use super::*;
use crate::backend::driver::{RxHalf, TxHalf};
use crate::backend::{
    CancelOutcome, ClaimError, EtfQueue, FlushStop, QueueError, ReturnReason, RouteError,
    SendError, TxItemOutcome,
};
use crate::sockets::errqueue::{ErrEntry, TxtimeCode};
use crate::sockets::ops::{Errno, RecvResult, SendResult};

/// The halves as a generic caller sees them: no inherent method is in
/// reach, so every call goes through the traits.
fn split(
    config: &SocketsConfig,
) -> (
    impl TxHalf + use<>,
    impl RxHalf + use<>,
    ScriptedSocket,
    CapabilitySnapshot,
) {
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let endpoint = SocketsEndpoint::open(config, InstanceId::FIRST, socket).unwrap();
    let snapshot = *endpoint.capabilities();
    let (tx, rx) = endpoint.split().unwrap();
    (tx, rx, observer, snapshot)
}

fn queue_config(route: RouteId, etf: Option<EtfQueue>) -> TxQueueConfig {
    TxQueueConfig {
        authority: Authority::FIRST,
        route,
        max_pending: nz(4),
        etf,
    }
}

fn send(tx: &mut impl TxHalf, queue: TxQueueId, token: u64) {
    let mut frame = tx.claim_tx(queue, 3).unwrap();
    frame.bytes_mut().copy_from_slice(b"abc");
    let commit = Commit {
        len: 3,
        token: SenderToken::new(token),
        options: TxOptions::none(),
    };
    assert!(frame.commit(commit).is_ok());
}

/// Flushes everything; returns the stop and the number of entries.
fn flush(tx: &mut impl TxHalf, queue: TxQueueId) -> (FlushStop, usize) {
    let mut report = TxReport::new();
    let request = FlushRequest {
        queue,
        max_datagrams: nz(64),
        max_bytes: u32::MAX,
    };
    let stop = tx.flush(request, &mut Gate::default(), &mut report).stop;
    (stop, drain(&mut report).len())
}

#[test]
fn the_tx_trait_opens_and_removes_routes_and_queues() {
    let (mut tx, _rx, _socket, snapshot) = split(&config());
    assert_eq!(*tx.capabilities(), snapshot);

    let route = tx.add_route(peer()).unwrap();
    let queue = tx.open_queue(queue_config(route, None)).unwrap();
    assert_eq!(tx.remove_route(route), Err(RouteError::InUse));

    // A close returns what is pending with its own reason, and ends the
    // queue: a cancel would leave it open.
    send(&mut tx, queue, 5);
    let mut report = TxReport::new();
    assert_eq!(
        tx.close_queue(queue, &mut report),
        Ok(CancelOutcome {
            returned: 1,
            more: false
        })
    );
    let entries = drain(&mut report);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].token.get(), 5);
    let reason = ReturnReason::QueueClosed;
    assert_eq!(entries[0].outcome, TxItemOutcome::Returned { reason });
    assert_eq!(tx.claim_tx(queue, 1).err(), Some(ClaimError::UnknownQueue));

    assert_eq!(tx.remove_route(route), Ok(()));
    assert_eq!(tx.remove_route(route), Err(RouteError::Unknown));
    assert_eq!(
        tx.open_queue(queue_config(route, None)),
        Err(QueueError::RouteUnknown)
    );
}

#[test]
fn the_tx_trait_clears_a_send_fault() {
    let (mut tx, _rx, socket, _) = split(&config());
    let route = tx.add_route(peer()).unwrap();
    let queue = tx.open_queue(queue_config(route, None)).unwrap();
    send(&mut tx, queue, 1);
    socket.push_send(SendResult::Sent {
        sent: 0,
        error: Some(Errno::MSGSIZE),
    });
    let faulted = FlushStop::Faulted(SendError::MessageTooLarge);
    assert_eq!(flush(&mut tx, queue), (faulted, 1));
    assert_eq!(flush(&mut tx, queue), (faulted, 0));
    assert_eq!(tx.retry_queue(queue), Ok(()));
    socket.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    assert_eq!(flush(&mut tx, queue), (FlushStop::Exposed, 1));
    assert_eq!(flush(&mut tx, queue), (FlushStop::QueueEmpty, 0));
}

#[test]
fn the_tx_trait_has_the_timed_route() {
    let mut config = config();
    config.etf_route = true;
    let (mut tx, _rx, socket, _) = split(&config);
    assert_eq!(tx.tai_now_ns(), None);
    socket.set_tai_now_ns(Some(1_000_000));
    assert_eq!(tx.tai_now_ns(), Some(1_000_000));

    let route = tx.add_route(peer()).unwrap();
    let etf = EtfQueue {
        interface: 2,
        priority: 3,
        delta_ns: 300_000,
    };
    let queue = tx.open_queue(queue_config(route, Some(etf))).unwrap();
    let dropped = ErrEntry::Txtime {
        txtime_ns: 1_000_007,
        code: TxtimeCode::Missed,
        errno: 62,
    };
    socket.push_etf_error(dropped);
    let mut out = [ErrEntry::Truncated; 2];
    assert_eq!(tx.drain_etf(queue, &mut out), Ok(1));
    assert_eq!(out, [dropped, ErrEntry::Truncated]);
    assert_eq!(tx.drain_etf(queue, &mut out), Ok(0));
}

#[test]
fn the_rx_trait_describes_the_half_and_shares_its_socket() {
    let (_tx, rx, socket, snapshot) = split(&config());
    assert_eq!(*rx.capabilities(), snapshot);
    assert_eq!(rx.max_datagram(), 256);

    let live = socket.live_descriptors();
    let mut shared = rx.share_recv().unwrap();
    assert_eq!(socket.live_descriptors(), live + 1);
    socket.push_recv_datagram(b"shard", Some(peer()));
    let mut slab = [0; 257];
    let mut results = [RecvResult::Error(Errno::AGAIN)];
    assert_eq!(shared.recv_batch(&mut slab, 257, &mut results), 1);
    assert!(matches!(
        results[0],
        RecvResult::Datagram { len: 5, source, .. } if source == Some(peer())
    ));
    assert_eq!(&slab[..5], b"shard");
    drop(shared);
    assert_eq!(socket.live_descriptors(), live);

    socket.fail_next_clone(Errno::NOMEM);
    assert_eq!(rx.share_recv().err(), Some(Errno::NOMEM));
}
