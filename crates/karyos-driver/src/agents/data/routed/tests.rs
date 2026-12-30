// SPDX-License-Identifier: Apache-2.0

//! A routed publication over scripted endpoints (rp-w4b1).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use karyos_io::backend::{BackendEpoch, InstanceId, TxReport};
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsRx};
use karyos_io::sockets::ops::{Errno, SendResult};
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::lanes::drr::Budget;
use karyos_protocol::network::{Alias, Datagram, TermParams, classify};
use karyos_sys::log_buffer::AppendOptions;

use super::super::super::ended::EndedBefore;
use super::super::super::{EndpointId, Half};
use super::super::testing::{TestLog, outbound, outbound_routed, outbound_routed_joined};
use super::super::{GuardSpec, Outbound};
use crate::agents::test_backend::Scripted;

const ALIAS: Alias = Alias {
    session_id: 5,
    stream_id: 6,
};

/// A second publication on the same endpoints (rp-w7a).
const OTHER_ALIAS: Alias = Alias {
    session_id: 7,
    stream_id: 6,
};

const TERM: TermParams = TermParams {
    term_length: 65_536,
    initial_term_id: 9,
    mtu: 1408,
};

/// What the endpoint of B proves for `outbound` from now on: nothing yet.
fn ended_b(outbound: &mut Outbound) -> EndedBefore {
    let ended = EndedBefore::default();
    outbound.set_ended(|endpoint| (endpoint == EndpointId(2)).then(|| ended.clone()));
    ended
}

/// The DATA datagrams one socket sent.
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// One scripted path: its TX half, observer and what it sent. The first
/// `blocked` send calls would block: they are not recorded.
fn path(id: u32, blocked: usize) -> ((EndpointId, Half<Scripted>), ScriptedSocket, Seen) {
    let (half, observer, seen, _rx) = path_rx(id, blocked);
    (half, observer, seen)
}

/// [`path`], keeping its RX half for a reset ([`reset`]).
fn path_rx(
    id: u32,
    blocked: usize,
) -> (
    (EndpointId, Half<Scripted>),
    ScriptedSocket,
    Seen,
    SocketsRx<ScriptedSocket>,
) {
    path_carrying(id, blocked, &[ALIAS])
}

/// [`path_rx`] for a socket that carries the publications of `aliases`.
fn path_carrying(
    id: u32,
    blocked: usize,
    aliases: &'static [Alias],
) -> (
    (EndpointId, Half<Scripted>),
    ScriptedSocket,
    Seen,
    SocketsRx<ScriptedSocket>,
) {
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let mut blocked = blocked;
    for _ in 0..blocked {
        observer.push_send(SendResult::Error(Errno::AGAIN));
    }
    observer.set_send_hook(Box::new(move |_, datagrams| {
        if let Some(left) = blocked.checked_sub(1) {
            blocked = left;
            return;
        }
        for datagram in datagrams {
            // A data batch, or a header-only DATA record (an EOS, ACS 17249).
            let Ok(Datagram::DataBatch(data) | Datagram::Heartbeat(data)) = classify(datagram)
            else {
                panic!("not a DATA datagram");
            };
            assert!(aliases.contains(&data.alias()), "{:?}", data.alias());
            record.lock().unwrap().push(data.bytes().to_vec());
        }
    }));
    let local = local();
    // Each path its own instance, so tickets never collide across routes.
    let instance = InstanceId::new(std::num::NonZeroU32::new(id).unwrap());
    let endpoint = SocketsEndpoint::open(&local, instance, socket).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    ((EndpointId(id), Half::tx(tx)), observer, seen, rx)
}

/// Resets the endpoint of `halves[at]` and reopens it at its next epoch,
/// as the endpoint table does; returns its new RX half.
fn reset(
    halves: &mut [(EndpointId, Half<Scripted>)],
    at: usize,
    rx: SocketsRx<ScriptedSocket>,
) -> SocketsRx<ScriptedSocket> {
    let placeholder = Half::Rx(Box::new(rx));
    let Half::Tx(tx) = std::mem::replace(&mut halves[at].1, placeholder) else {
        panic!("not a TX half");
    };
    let Half::Rx(rx) = std::mem::replace(&mut halves[at].1, Half::Rx(Box::new(dummy_rx()))) else {
        panic!("not an RX half");
    };
    let mut endpoint = SocketsEndpoint::join(*tx, *rx).ok().unwrap();
    let mut report = TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
    let local = local();
    let _ = endpoint.reopen(&local).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    halves[at].1 = Half::tx(tx);
    rx
}

/// Each path's endpoint: two routes, and two queues (one lane and the
/// repair queue), so a second open of the lane queues would fail.
fn local() -> SocketsConfig {
    let mut local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    local.max_routes = NonZeroU16::new(2).unwrap();
    local.max_queues = NonZeroU16::new(3).unwrap();
    local
}

/// An RX half of a throwaway endpoint, a placeholder while one is reset.
fn dummy_rx() -> SocketsRx<ScriptedSocket> {
    let local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    let endpoint = SocketsEndpoint::open(&local, InstanceId::FIRST, ScriptedSocket::new()).unwrap();
    endpoint.split().unwrap().1
}

fn sent(observer: &ScriptedSocket, times: usize) {
    for _ in 0..times {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
}

/// Two paths, A (endpoint 1) and A2 (endpoint 2), each toward its own
/// destination, with `messages` of 1000 bytes (one per datagram) committed on one lane.
fn routed(messages: u8) -> (Box<Outbound>, TestLog) {
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, false);
    for i in 0..messages {
        let _ = log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
    (outbound, log)
}

/// One message's aligned frame: its 32 byte header and 1000 bytes.
const FRAME: u64 = 1056;

const BUDGET: Budget = Budget {
    work: 64,
    bytes: 1 << 20,
};

/// Each committed datagram goes out once on each path, in order; the
/// lane is debited once per datagram and the sent frontier is the
/// highest position submitted.
#[test]
fn every_datagram_goes_on_both_paths_once() {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(3);
    assert!(outbound.is_routed());
    assert_eq!(
        outbound.route_endpoints().collect::<Vec<_>>(),
        [EndpointId(1), EndpointId(2)]
    );
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    let seen_a = seen_a.lock().unwrap().clone();
    let seen_b = seen_b.lock().unwrap().clone();
    assert_eq!(seen_a.len(), 3);
    assert_eq!(seen_a, seen_b);
    // In order: message `i` is filled with `i`, after its 32 byte header.
    for (i, bytes) in seen_a.iter().enumerate() {
        assert_eq!(usize::from(bytes[32]), i);
    }
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(sender.debited(0), Some(2 * FRAME));
    assert_eq!(sender.counters(0).unwrap().skipped, 0);
    assert_eq!(sender.counters(1).unwrap().skipped, 0);
    let frontier = outbound.readers()[0].sent_position();
    assert_eq!(frontier, 3 * FRAME);
}

/// karyos#1738: the bytes of a datagram count once, as the datagram does, with
/// one path or two, and also when only one of the two took a copy. A datagram
/// that no path took adds nothing.
#[test]
fn the_bytes_of_a_datagram_count_once_over_both_paths() {
    let messages = |log: &mut TestLog| {
        for size in [1000_usize, 40, 200] {
            let _ = log.publications[0]
                .append(&vec![1; size], AppendOptions::default())
                .unwrap();
            // Each its own datagram.
            let _ = log.publications[0]
                .append(&[2; 1300], AppendOptions::default())
                .unwrap();
        }
    };
    let ((_, mut half), observer, one_seen) = path(1, 0);
    sent(&observer, 16);
    let to = SocketAddr::from(([127, 0, 0, 1], 41_000));
    let (mut one, mut log) = outbound(EndpointId(1), ALIAS, to, TERM, 1, false);
    messages(&mut log);
    let Half::Tx(tx) = &mut half else {
        panic!("not a TX half");
    };
    for now in 0..8 {
        let _ = one.serve(tx, BUDGET, None, now).unwrap();
    }
    let on_the_wire = |seen: &Seen| {
        let seen = seen.lock().unwrap();
        let bytes: usize = seen.iter().map(Vec::len).sum();
        (seen.len(), u64::try_from(bytes).unwrap())
    };
    let (datagrams, bytes) = on_the_wire(&one_seen);
    assert_eq!(datagrams, 6);
    let expected = (one.counters().staged, one.counters().bytes);
    assert_eq!(expected, (6, bytes));

    for withheld in [0, 2] {
        let (a, observer_a, seen_a) = path(1, 0);
        let (b, observer_b, seen_b) = path(2, 0);
        sent(&observer_a, 16);
        sent(&observer_b, 16);
        let mut halves = vec![a, b];
        let (mut two, mut log) = routed(0);
        messages(&mut log);
        for route in 0..2 {
            two.withhold_route(route, u32::MAX);
        }
        let _ = two.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
        assert_eq!((two.counters().staged, two.counters().bytes), (0, 0));
        two.withhold_route(0, 0);
        two.withhold_route(1, withheld);
        for now in 1..9 {
            let _ = two.serve_routes(&mut halves, BUDGET, None, now).unwrap();
        }
        assert_eq!(on_the_wire(&seen_a), (6, bytes));
        let skipped = usize::try_from(withheld).unwrap();
        assert_eq!(on_the_wire(&seen_b).0, 6 - skipped);
        let counted = (two.counters().staged, two.counters().bytes);
        assert_eq!(counted, expected, "withheld {withheld}");
    }
}

/// karyos#1619: the first sends name the endpoints that took DATA, once:
/// not a path whose buffer is full, and none in a cycle that sent nothing.
#[test]
fn the_first_sends_name_the_paths_that_took_data() {
    let (a, observer_a, _) = path(1, 0);
    let (b, _observer_b, _) = path(2, 8);
    sent(&observer_a, 16);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    let first: Vec<_> = outbound.take_first_sends().into_iter().flatten().collect();
    assert_eq!(first, [EndpointId(1)]);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert!(outbound.take_first_sends().iter().all(Option::is_none));
}

/// karyos#1594: a new epoch of one path's endpoint ends that path's need of
/// a reset without serving it, and no other's; a need that arose in the
/// epoch stays.
#[test]
fn a_new_epoch_ends_only_its_own_paths_older_need_of_a_reset() {
    let (a, observer_a, _) = path(1, 0);
    let (b, observer_b, _) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    for route in &mut outbound.routed.as_deref_mut().unwrap().routes {
        route.needs_reset = true;
    }
    let epoch = karyos_io::backend::BackendEpoch::FIRST;
    let needing = |outbound: &Outbound| -> Vec<EndpointId> {
        outbound
            .routed
            .as_deref()
            .unwrap()
            .routes_needing_reset()
            .collect()
    };
    outbound.reset_done(EndpointId(1), epoch);
    assert_eq!(needing(&outbound), [EndpointId(1), EndpointId(2)]);
    outbound.reset_done(EndpointId(1), epoch.next().unwrap());
    assert_eq!(needing(&outbound), [EndpointId(2)]);
}

/// A path that would block falls behind and catches up: it sends every
/// datagram afterwards, counted late, while the frontier never moves
/// back and nothing is debited twice.
#[test]
fn a_blocked_path_catches_up_without_a_second_debit() {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 8);
    sent(&observer_a, 16);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(3);
    let mut frontier = 0;
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
        let now = outbound.sent_high(0).unwrap();
        assert!(now >= frontier);
        frontier = now;
    }
    assert_eq!(seen_a.lock().unwrap().len(), 3);
    assert!(seen_b.lock().unwrap().is_empty());
    let debited = outbound.routed_sender().unwrap().debited(0);
    assert!(debited.is_some());
    sent(&observer_b, 16);
    // Each call catches up at most one copy per route and lane, after the
    // blocked calls left in its script.
    for _ in 0..16 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
        let now = outbound.sent_high(0).unwrap();
        assert!(now >= frontier);
        frontier = now;
    }
    assert_eq!(*seen_b.lock().unwrap(), *seen_a.lock().unwrap());
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(sender.debited(0), debited);
    assert_eq!(sender.counters(1).unwrap().late, 3);
    assert_eq!(sender.counters(0).unwrap().late, 0);
    assert_eq!(frontier, 3 * FRAME);
    assert_eq!(outbound.readers()[0].sent_position(), 3 * FRAME);
}

/// A path without a TX half this cycle (its endpoint is resetting) does
/// not stop the other: the publication goes on the path it has.
#[test]
fn a_missing_path_does_not_stop_the_other() {
    let (a, observer_a, seen_a) = path(1, 0);
    sent(&observer_a, 16);
    let mut halves = vec![a];
    let (mut outbound, _log) = routed(2);
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(sender.counters(1).unwrap().skipped, 2);
    assert_eq!(outbound.readers()[0].sent_position(), 2 * FRAME);
}

/// rp-w4b2a: a guard on a routed publication gates every path. A close
/// that lands while path A sends stops path B's copy, and the aborted
/// copies come back on every path, so nothing stays in flight.
#[test]
fn a_guard_close_stops_every_path() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(1);
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    let spec = GuardSpec {
        lease: None,
        handoff_bound: 0,
        word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
        cell: Arc::clone(&cell),
        epoch: 2,
        empty_since: None,
        rate: None,
        reserve: None,
        policy: None,
        frontier: Default::default(),
    };
    outbound.guard(spec, 0).unwrap();
    // The close lands as path A's socket sends.
    let closing = Arc::clone(&word);
    observer_a.set_send_hook(Box::new(move |_, _| {
        let _ = karyos_sys::guard::close(&closing.words()[0]);
    }));
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert!(
        seen_a.lock().unwrap().is_empty(),
        "the hook replaced the recorder"
    );
    assert_eq!(observer_a.send_calls(), 1);
    assert!(seen_b.lock().unwrap().is_empty());
    let applied = cell.try_read().unwrap();
    assert_eq!(applied.positions[0], FRAME);
    assert_eq!(applied.in_flight, 0);
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(
        (sender.pending(0, 0), sender.pending(0, 1)),
        (Some(0), Some(0))
    );
}

/// #321 review P1: with path B absent and path A blocked, no frame is read
/// that no path can take. Once A unblocks, every message goes out on it, in
/// order: none is lost.
#[test]
fn no_frame_is_lost_while_no_path_can_take_it() {
    let (a, observer_a, seen_a) = path(1, 8);
    let mut halves = vec![a];
    let (mut outbound, _log) = routed(20);
    // Every send would block: A's queue fills, B has no half.
    for _ in 0..8 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(observer_a.send_calls(), 8);
    sent(&observer_a, 64);
    for _ in 0..40 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    let seen = seen_a.lock().unwrap().clone();
    assert_eq!(seen.len(), 20);
    for (i, bytes) in seen.iter().enumerate() {
        assert_eq!(usize::from(bytes[32]), i);
    }
    assert_eq!(outbound.counters().queue_failures, 0);
}

/// #321 review P3 (M7): copies leave out of order across routes within one
/// call: route A submits two positions, then route B catches up the first.
/// The sent frontier is the highest, and no copy reads as mismatched.
#[test]
fn copies_leaving_out_of_order_across_routes_keep_the_frontier() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 1);
    sent(&observer_a, 16);
    sent(&observer_b, 1);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(2);
    // One call: B blocks in serve, A sends both, B catches up the first and
    // blocks again.
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(1));
    assert_eq!(outbound.sent_high(0), Some(2 * FRAME));
    seen_b.lock().unwrap().clear();
    sent(&observer_b, 16);
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    assert_eq!(outbound.sent_high(0), Some(2 * FRAME));
    assert_eq!(outbound.counters().mismatched, 0);
}

/// #321 review P2: a failed route resets only its own endpoint. Path B's
/// half fails; only B's endpoint is asked for a reset, once per request
/// cycle, while A keeps sending. B's new epoch clears it, and B takes the
/// frames from the current selection point on.
#[test]
fn a_failed_route_resets_only_its_endpoint() {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b, rx_b) = path_rx(2, 0);
    observer_b.push_send(SendResult::Error(Errno::BADF));
    sent(&observer_a, 32);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(2);
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    // One attempt on B, which failed; its half stays stopped.
    assert_eq!(observer_b.send_calls(), 1);
    assert!(outbound.needs_reset());
    let mut posted = Vec::new();
    let done = outbound.post_reset_requests(0, |endpoint| {
        posted.push(endpoint);
        true
    });
    assert_eq!(done, (1, 0));
    assert_eq!(posted, [EndpointId(2)]);
    // Not due again within the request cycles.
    assert_eq!(outbound.post_reset_requests(1, |_| true), (0, 0));
    let _rx_b = reset(&mut halves, 1, rx_b);
    sent(&observer_b, 32);
    // B left on its fault (RP-8); after its backoff (10 ms) it returns on
    // its new epoch (RP-9).
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 20_000_000)
        .unwrap();
    let _ = log.publications[0]
        .append(&[9; 1000], AppendOptions::default())
        .unwrap();
    for _ in 0..4 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, 20_000_000)
            .unwrap();
    }
    assert!(!outbound.needs_reset());
    assert_eq!(seen_a.lock().unwrap().len(), 3);
    let seen_b = seen_b.lock().unwrap();
    // The failed attempt, then only the new message: B rejoins at the
    // selection point.
    assert_eq!(seen_b.len(), 2, "B rejoins at the selection point");
    assert_eq!(seen_b[1][32], 9);
}

/// #321 review P2: after a routed reset that leaves no route holding a
/// reliable lane's copies, the lane reads again from its registered
/// position, as on one path: nothing is lost. Unreliable, the gap stays for
/// the receivers' gap policy.
#[test]
fn a_reset_with_no_copy_left_rewinds_a_reliable_lane() {
    for reliable in [true, false] {
        let (a, observer_a, seen_a, rx_a) = path_rx(1, 2);
        let mut halves = vec![a];
        let routes = [(EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000)))];
        let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, reliable);
        for i in 0..2u8 {
            let _ = log.publications[0]
                .append(&[i; 1000], AppendOptions::default())
                .unwrap();
        }
        // Both datagrams staged; the socket blocks.
        for _ in 0..2 {
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
        }
        assert!(seen_a.lock().unwrap().is_empty());
        let _rx_a = reset(&mut halves, 0, rx_a);
        sent(&observer_a, 32);
        for _ in 0..4 {
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
        }
        let seen = seen_a.lock().unwrap().len();
        assert_eq!(seen, if reliable { 2 } else { 0 }, "reliable {reliable}");
    }
}

/// #321 review P2: repair on a routed publication uses the founding route
/// opened by `open_routes`, never a second route: staging stays in step.
#[test]
fn repair_on_a_routed_publication_opens_no_second_route() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 32);
    sent(&observer_b, 32);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let identity = karyos_protocol::network::Identity {
        driver_id: [1, 2],
        registration_id: 1,
        incarnation: 1,
    };
    outbound
        .enable_repair(
            &crate::agents::repair::RepairConfig::default(),
            TERM.term_length,
            identity,
        )
        .unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    let Half::Tx(tx) = &mut halves[0].1 else {
        panic!("not a TX half");
    };
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    let _ = outbound.serve_repair(tx, &mut budget, 0);
    assert_eq!(outbound.counters().queue_failures, 0);
    let _ = log.publications[0]
        .append(&[5; 1000], AppendOptions::default())
        .unwrap();
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(outbound.counters().staged_refused, 0);
    assert!(!outbound.needs_reset());
}

/// The repair rig's publication, log, halves, what each path saw, and B's
/// socket.
type RepairRig = (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    [Seen; 2],
    ScriptedSocket,
);

/// rp-w6's two-path repair rig: a reliable routed publication with repair,
/// the default path policy, one message sent on both paths.
/// B's socket takes only that message: scripted later, or it would block.
fn repair_rig() -> RepairRig {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 32);
    sent(&observer_b, 1);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    outbound
        .enable_repair(
            &crate::agents::repair::RepairConfig::default(),
            TERM.term_length,
            repair_identity(),
        )
        .unwrap();
    outbound.set_path_policy(super::super::PathPolicy::default());
    commit(&mut log, 0, 1);
    for now in 0..4 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    (outbound, log, halves, [seen_a, seen_b], observer_b)
}

fn repair_identity() -> karyos_protocol::network::Identity {
    karyos_protocol::network::Identity {
        driver_id: [1, 2],
        registration_id: 1,
        incarnation: 1,
    }
}

/// A NAK for the first datagram.
fn first_nak() -> karyos_protocol::network::Nak {
    use karyos_protocol::frame::Lane;
    use karyos_protocol::network::{Nak, NakRange, Receiver};
    Nak {
        alias: ALIAS,
        identity: repair_identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        range: NakRange {
            lane: Lane::ZERO,
            length: u32::try_from(FRAME).unwrap(),
            start: 0,
        },
    }
}

const MEMBER: crate::repair::admission::Requester = crate::repair::admission::Requester::Member {
    join: 0,
    consumption: 0,
    window: 1 << 20,
};

/// RP-11: a repair goes on every live path, debited once: the job is
/// submitted on both paths and counted once.
#[test]
fn a_repair_goes_on_every_live_path() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, mut halves, [seen_a, seen_b], observer_b) = repair_rig();
    sent(&observer_b, 1);
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (1, true), 10),
        NakOutcome::Queued
    );
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    let served = outbound.serve_repair_routes(&mut halves, &mut budget, 20);
    assert_eq!(served, 1, "one datagram, debited once");
    // The budget is spent once, whatever the paths it went on (#355 review).
    assert_eq!(
        budget.bytes,
        crate::repair::scheduler::RepairBudget::default().bytes - FRAME,
        "debited once"
    );
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    assert_eq!(seen_b.lock().unwrap().len(), 2);
    assert_eq!(outbound.repair_route_counts(0).unwrap().submitted, 1);
    assert_eq!(outbound.repair_route_counts(1).unwrap().submitted, 1);
    assert_eq!(outbound.repair().unwrap().counts().submitted, 1);
    // The job is complete: nothing more to serve.
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 30),
        0
    );
}

/// RP-11: a path with no room for a repair skips it, counted; the job
/// completes on the other path and is not held open.
#[test]
fn a_full_path_skips_a_repair_and_the_job_completes() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, mut halves, [seen_a, _seen_b], _observer_b) = repair_rig();
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, true), 10),
        NakOutcome::Queued
    );
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 20),
        1
    );
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    let b = outbound.repair_route_counts(1).unwrap();
    assert_eq!((b.submitted, b.skipped), (0, 1), "{b:?}");
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 30),
        0
    );
    let (_, jobs, _) = outbound.repair().unwrap().parts();
    assert_eq!(jobs.counts().done, 1);
}

/// RP-11: a path out of the live set takes no repair.
#[test]
fn a_left_path_takes_no_repair() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, mut halves, [seen_a, seen_b], observer_b) = repair_rig();
    sent(&observer_b, 1);
    outbound.leave_before_serve(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 5).unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, true), 10),
        NakOutcome::Queued
    );
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(outbound.serve_repair_routes(&mut halves, &mut budget, 6), 1);
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    assert_eq!(outbound.repair_route_counts(1).unwrap().skipped, 0);
}

/// RP-11 (decision C): a step 8 ERR goes once, on the path its requester
/// asked on. A NAK from the middle of a frame is refused at step 8.
#[test]
fn a_step_8_err_goes_on_the_requesters_path() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, mut halves, _seen, _observer_b) = repair_rig();
    let mut nak = first_nak();
    nak.range.start = 32;
    nak.range.length = 64;
    assert_eq!(
        outbound.nak_on(&nak, MEMBER, (1, true), 10),
        NakOutcome::Queued
    );
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 20),
        0
    );
    let mut replies = Vec::new();
    outbound.drain_repair_replies_on(|reply, endpoint| replies.push((endpoint, reply.reason)));
    assert_eq!(
        replies,
        [(
            EndpointId(2),
            karyos_protocol::network::NakReplyReason::RangeInvalid
        )]
    );
}

/// #355 review: a NAK that joins a job is recorded too. Two receivers ask
/// for the same interval on path A; the second one's copy on B is
/// absorbed.
#[test]
fn a_joining_naks_copy_is_absorbed() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, _halves, _seen, _observer_b) = repair_rig();
    let mut second = first_nak();
    second.receiver.receiver_id = 2;
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, true), 10),
        NakOutcome::Queued
    );
    assert_eq!(
        outbound.nak_on(&second, MEMBER, (0, true), 11),
        NakOutcome::Queued
    );
    assert!(outbound.absorbs(&second, 1, 12));
}

/// #355 review: a NAK whose receiver id is not validated yet takes no part
/// in absorption: it records nothing, so its copy is served.
#[test]
fn an_unvalidated_nak_records_nothing() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, _halves, _seen, _observer_b) = repair_rig();
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, false), 10),
        NakOutcome::Queued
    );
    assert!(!outbound.absorbs(&first_nak(), 1, 11));
}

/// #355 review: a path in the live set that cannot take a repair (here
/// detached: no TX half) skips it, counted.
#[test]
fn a_detached_live_path_counts_its_skipped_repairs() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, mut halves, _seen, _observer_b) = repair_rig();
    let b_half = halves.pop().unwrap();
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, true), 10),
        NakOutcome::Queued
    );
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 20),
        1
    );
    let b = outbound.repair_route_counts(1).unwrap();
    assert_eq!((b.submitted, b.skipped), (0, 1), "{b:?}");
    halves.push(b_half);
}

/// RP-11: the copy of a NAK on the other path within `path_skew_window` is
/// absorbed; on the same path it is a retry; past the window it is not.
#[test]
fn a_nak_copy_on_the_other_path_is_absorbed() {
    use crate::agents::repair::NakOutcome;

    let (mut outbound, _log, _halves, _seen, _observer_b) = repair_rig();
    let window = super::super::PathPolicy::default().skew_window;
    assert!(!outbound.absorbs(&first_nak(), 0, 10));
    assert_eq!(
        outbound.nak_on(&first_nak(), MEMBER, (0, true), 10),
        NakOutcome::Queued
    );
    assert!(outbound.absorbs(&first_nak(), 1, 10 + window));
    assert!(!outbound.absorbs(&first_nak(), 0, 20), "a retry");
    assert!(!outbound.absorbs(&first_nak(), 1, 11 + window), "past it");
    assert_eq!(outbound.repair().unwrap().absorb_counts().absorbed, 1);
}

/// karyos#1056: a channel's `path-skew` replaces the path policy's skew
/// window for absorbing NAK copies, set before the policy is applied.
#[test]
fn a_channels_path_skew_sets_the_absorb_window() {
    let (mut outbound, _log, _halves, _seen, _observer_b) = repair_rig();
    let policy = super::super::PathPolicy::default().skew_window;
    let window = policy * 5;
    outbound.set_path_skew(Some(window));
    outbound.set_path_policy(super::super::PathPolicy::default());
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 10);
    assert!(outbound.absorbs(&first_nak(), 1, 10 + window));
    assert!(!outbound.absorbs(&first_nak(), 1, 11 + window), "past it");
}

/// A reset of one route while another still holds a reliable lane's
/// copies does not rewind: the other route sends them, and the reset
/// route rejoins at the selection point (RP-9).
#[test]
fn a_reset_while_another_route_holds_the_copies_does_not_rewind() {
    let (a, observer_a, seen_a) = path(1, 2);
    let (b, observer_b, seen_b, rx_b) = path_rx(2, 2);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let _ = log.publications[0]
        .append(&[0; 1000], AppendOptions::default())
        .unwrap();
    // Staged on both; both sockets block.
    for _ in 0..2 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    let _rx_b = reset(&mut halves, 1, rx_b);
    sent(&observer_a, 32);
    sent(&observer_b, 32);
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    assert!(seen_b.lock().unwrap().is_empty(), "no rewind onto B");
}

/// #321 merge review: two paths on one endpoint are refused, since each
/// route's TX half is found by its endpoint; so are no path and more than
/// four.
#[test]
fn routes_need_their_own_endpoints() {
    use super::super::OutboundError;

    let at = |id: u32, host: u8| {
        (
            EndpointId(id),
            SocketAddr::from(([127, 0, 0, host], 41_000)),
        )
    };
    assert_eq!(super::check_routes(&[at(1, 1), at(2, 2)]), Ok(()));
    assert_eq!(
        super::check_routes(&[at(1, 1), at(1, 2)]),
        Err(OutboundError::Routes)
    );
    assert_eq!(
        super::check_routes(&[at(1, 1), at(2, 2), at(1, 3)]),
        Err(OutboundError::Routes)
    );
    assert_eq!(super::check_routes(&[]), Err(OutboundError::Routes));
    let five: Vec<_> = (1..=5).map(|id| at(id, 1)).collect();
    assert_eq!(super::check_routes(&five), Err(OutboundError::Routes));
}

/// #331 review (M4): a route waiting for its reset takes no new copies;
/// the datagram is skipped there and goes on the other route.
#[test]
fn a_route_waiting_for_its_reset_takes_no_copy() {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(1);
    // Opened on both, then route B waits for its reset.
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    outbound.routed.as_deref_mut().unwrap().routes[1].needs_reset = true;
    let skipped = outbound
        .routed_sender()
        .unwrap()
        .counters(1)
        .unwrap()
        .skipped;
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(sender.pending(0, 1), Some(0));
    assert_eq!(sender.counters(1).unwrap().skipped, skipped + 1);
    assert_eq!(seen_a.lock().unwrap().len(), 2);
}

/// #331 review (M6): a copy committed but refused by the sender's record
/// (here a datagram read again below the route's last copy) marks its route
/// for a reset, which then takes nothing more.
#[test]
fn a_refused_copy_marks_its_route_for_a_reset() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, _observer_b, _seen_b, rx_b) = path_rx(2, 4);
    sent(&observer_a, 16);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let _ = log.publications[0]
        .append(&[0; 1000], AppendOptions::default())
        .unwrap();
    // A sends it; B blocks and keeps its copy at position 0.
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(1));
    assert!(!outbound.needs_reset());
    // The lane reads position 0 again: B's copy of it is out of order.
    outbound.readers_mut()[0].rewind().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert_eq!(outbound.counters().staged_refused, 1);
    assert!(outbound.routed.as_deref().unwrap().routes[1].needs_reset);
    assert!(outbound.needs_reset());
    // The reset returns the unrecorded item.
    let _rx_b = reset(&mut halves, 1, rx_b);
}

/// #331 review P3-3: a route waiting for its reset holds no copies that
/// count against a rewind: they will be dropped. A reset of the other route
/// then rewinds the reliable lane, as if it were alone.
#[test]
fn a_resetting_routes_copies_do_not_block_a_rewind() {
    let (a, observer_a, seen_a, rx_a) = path_rx(1, 2);
    let (b, _observer_b, _seen_b, rx_b) = path_rx(2, 8);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let _ = log.publications[0]
        .append(&[0; 1000], AppendOptions::default())
        .unwrap();
    // Staged on both; both block. Then B waits for its reset.
    for _ in 0..2 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    outbound.routed.as_deref_mut().unwrap().routes[1].needs_reset = true;
    let _rx_a = reset(&mut halves, 0, rx_a);
    sent(&observer_a, 32);
    for _ in 0..4 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    }
    assert_eq!(seen_a.lock().unwrap().len(), 1, "A sends it again");
    let _rx_b = reset(&mut halves, 1, rx_b);
}

/// rp-w5a test policy: a 1 ms window, the default 50%, and a minimum of
/// eight datagrams' bytes, so one early skip decides nothing.
fn policy() -> super::super::PathPolicy {
    super::super::PathPolicy {
        lag_limit: 1_000_000,
        skip_percent: 50,
        skip_min_bytes: 8 * FRAME,
        ..super::super::PathPolicy::default()
    }
}

/// Commits `count` more messages of 1000 bytes on lane 0, from `first`.
fn commit(log: &mut TestLog, first: u8, count: u8) {
    for i in first..first + count {
        let _ = log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
}

/// RP-8: a path that skips a minority of the window's datagrams is
/// `Degraded` and stays in the live set; one that skips most leaves it,
/// counted, and takes nothing more.
#[test]
fn a_lagging_path_leaves_and_a_microburst_does_not() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 64);
    sent(&observer_b, 2);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    // Both take every datagram: neither degraded.
    commit(&mut log, 0, 2);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    assert_eq!(outbound.path_state(1), Some((true, false)));
    // B blocks: its queue fills, and later datagrams skip it.
    for _ in 0..16 {
        observer_b.push_send(SendResult::Error(Errno::AGAIN));
    }
    let before = observer_b.send_calls();
    commit(&mut log, 2, 20);
    for now in 20..30 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(1), Some((false, false)), "B left");
    assert_eq!(outbound.routed_sender().unwrap().is_live(1), Some(false));
    let counters = outbound.path_counters(1).unwrap();
    assert_eq!(counters.exits, 1);
    assert_eq!(counters.degraded, 1);
    assert_eq!(outbound.path_state(0), Some((true, false)), "A stays");
    // Out of the live set, B takes no copy and no flush.
    let calls = observer_b.send_calls();
    assert!(calls > before);
    commit(&mut log, 22, 2);
    for now in 30..34 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(observer_b.send_calls(), calls);
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
    let _ = seen_b;
}

/// RP-8: the last live path never leaves, whatever it skips; and a window
/// with nothing selected (0/0) decides nothing.
#[test]
fn the_last_live_path_never_leaves() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    // A 0/0 window: nothing selected, nothing decided.
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    assert_eq!(outbound.path_state(0), Some((true, false)));
    assert_eq!(outbound.path_state(1), Some((true, false)));
    // B lags and leaves; then A lags too and stays: the live set is never
    // empty.
    for _ in 0..32 {
        observer_b.push_send(SendResult::Error(Errno::AGAIN));
    }
    sent(&observer_a, 64);
    commit(&mut log, 0, 20);
    for now in 20..30 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    for _ in 0..64 {
        observer_a.push_send(SendResult::Error(Errno::AGAIN));
    }
    commit(&mut log, 20, 20);
    for now in 30..60 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(0).map(|state| state.0), Some(true));
    assert_eq!(outbound.path_counters(0).unwrap().exits, 0);
}

/// RP-8: a microburst costs a few skipped datagrams and no exit. B misses
/// one datagram of four (its half absent for a cycle): it is `Degraded`
/// and stays in the live set.
#[test]
fn a_microburst_degrades_without_an_exit() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a];
    let (mut outbound, mut log) = routed(0);
    // A minimum of four datagrams' bytes: the window below is past it.
    outbound.set_path_policy(super::super::PathPolicy {
        skip_min_bytes: 4 * FRAME,
        ..policy()
    });
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    halves.push(b);
    commit(&mut log, 1, 3);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 20)
        .unwrap();
    assert_eq!(outbound.path_state(1), Some((true, true)), "degraded, live");
    assert_eq!(outbound.path_counters(1).unwrap().exits, 0);
}

/// #16835: the copies a leaving path held alone, above the debited
/// position, are counted: no live path sends them, and the receivers get
/// them by NAK or close the gap by their gap policy.
#[test]
fn a_leaving_paths_lone_copies_are_counted() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    for _ in 0..32 {
        observer_b.push_send(SendResult::Error(Errno::AGAIN));
    }
    sent(&observer_a, 64);
    let mut halves = vec![b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    // Only B is there for the first datagram: A skips it, B holds it.
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    halves.insert(0, a);
    // B stays blocked: the lane waits on B alone, A cannot send. Under
    // `path_lag_limit` (1 ms here) B stays; past it, B leaves (ACS 16856).
    commit(&mut log, 1, 20);
    // Many cycles inside `path_lag_limit`: time decides, not cycles.
    for now in (20..990_000).step_by(20_000) {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    assert_eq!(observer_a.send_calls(), 0, "the lane waits on B");
    // The next cycle spans the limit from the stall's start.
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1_000_100)
        .unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    assert_eq!(outbound.path_counters(1).unwrap().copies_abandoned, 1);
    // The head moves on: A resumes.
    for now in 1_000_200..1_000_210 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert!(observer_a.send_calls() > 0, "A resumes");
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
}

/// #16782 (2): a path's leave settles the guard gate's ring for it, so a
/// close acknowledgement afterwards does not wait on the left path.
#[test]
fn a_close_after_a_leave_does_not_wait_on_the_left_path() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    for _ in 0..32 {
        observer_b.push_send(SendResult::Error(Errno::AGAIN));
    }
    sent(&observer_a, 64);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    outbound
        .guard(
            GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    commit(&mut log, 0, 20);
    for now in 10..20 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 30)
        .unwrap();
    let applied = cell.try_read().unwrap();
    assert_eq!(applied.epoch, 3);
    assert_eq!(applied.in_flight, 0, "nothing waits on the left path");
}

/// RP-9 test policy: backoffs of 10 ns doubling to 40 ns, reset after
/// 100 ns live; leaving by the hook only.
fn return_policy() -> super::super::PathPolicy {
    super::super::PathPolicy {
        backoff_initial: 10,
        backoff_max: 40,
        backoff_reset: 100,
        ..policy()
    }
}

/// RP-9: a flapping path backs off 10, 20, 40 and then 40 again (the
/// maximum), counting every exit and entry.
#[test]
fn a_flapping_path_backs_off_doubling_to_the_maximum() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 64);
    sent(&observer_b, 64);
    let mut halves = vec![a, b];
    let (mut outbound, _log) = routed(0);
    outbound.set_path_policy(return_policy());
    let mut now = 1000;
    for wait in [10u64, 20, 40, 40] {
        outbound.leave_before_serve(1);
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now + wait - 1)
            .unwrap();
        assert_eq!(
            outbound.path_state(1).map(|state| state.0),
            Some(false),
            "still waiting at {wait} - 1"
        );
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now + wait)
            .unwrap();
        assert_eq!(
            outbound.path_state(1).map(|state| state.0),
            Some(true),
            "back after {wait}"
        );
        now += wait + 1;
    }
    let counters = outbound.path_counters(1).unwrap();
    assert_eq!((counters.exits, counters.entries), (4, 4));
}

/// RP-9: a returning path bounds `sent_low` only from its first submit;
/// live for `path_backoff_reset`, its wait starts over.
#[test]
fn a_returning_path_counts_from_its_first_submit() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 64);
    sent(&observer_b, 64);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(return_policy());
    // B leaves before serve and holds out while A sends two datagrams.
    outbound.leave_before_serve(1);
    commit(&mut log, 0, 2);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1000)
        .unwrap();
    let a_front = outbound.sent_low(0).unwrap();
    assert_eq!(a_front, 2 * FRAME, "A alone bounds it");
    // Back after 10 ns, but nothing submitted yet: still A's frontier.
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1010)
        .unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    assert_eq!(outbound.sent_low(0), Some(a_front));
    assert!(outbound.routed.as_deref().unwrap().routes[1].returning);
    // B submits from the selection point on: it is live, and bounds it.
    commit(&mut log, 2, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1020)
        .unwrap();
    assert!(!outbound.routed.as_deref().unwrap().routes[1].returning);
    assert_eq!(outbound.sent_low(0), Some(3 * FRAME));
    // Live past the reset, after a submit: its wait starts over.
    assert_eq!(outbound.routed.as_deref().unwrap().routes[1].backoff, 10);
    commit(&mut log, 3, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1200)
        .unwrap();
    assert_eq!(outbound.routed.as_deref().unwrap().routes[1].backoff, 0);
}

/// RP-8: a frame a path skipped counts as passed for its frontier, so
/// `sent_low` is not held at a skipped position.
#[test]
fn a_skipped_frame_passes_the_paths_frontier() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 16);
    sent(&observer_b, 16);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(return_policy());
    outbound.withhold_route(1, 1);
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1000)
        .unwrap();
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
    assert_eq!(outbound.sent_low(0), Some(FRAME));
}

/// RP-8 and RP-9: a faulted route leaves while another is live; its queue
/// is not retried until it returns after its backoff, through
/// `retry_queue`, and then it sends again.
#[test]
fn a_faulted_route_leaves_and_returns_by_retry() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 64);
    observer_b.push_send(SendResult::Error(Errno::NETUNREACH));
    sent(&observer_b, 64);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(return_policy());
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1000)
        .unwrap();
    assert_eq!(
        outbound.path_state(1).map(|state| state.0),
        Some(false),
        "B left"
    );
    let calls = observer_b.send_calls();
    // During its backoff: no retry, no flush.
    commit(&mut log, 1, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1005)
        .unwrap();
    assert_eq!(observer_b.send_calls(), calls);
    assert_eq!(
        outbound.routed_sender().unwrap().needs_control(0, 1),
        Some(true),
        "not retried while it is out"
    );
    // Back after 10 ns: retried, and its next copies go.
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1010)
        .unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    commit(&mut log, 2, 1);
    for now in 1011..1015 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert!(observer_b.send_calls() > calls);
    assert!(!seen_b.lock().unwrap().is_empty());
    assert!(!outbound.needs_reset());
}

/// #350 review P2: a returning path that has not submitted is not live for
/// the leave guard. B leaves and returns while its socket blocks, then A
/// faults: A stays, the last path that can send, and `sent_low` keeps a
/// frontier.
#[test]
fn a_returning_path_does_not_let_the_last_live_one_leave() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(return_policy());
    outbound.leave_before_serve(1);
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1000)
        .unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    // Back after 10 ns; its socket blocks, so it submits nothing.
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1010)
        .unwrap();
    assert!(outbound.routed.as_deref().unwrap().routes[1].returning);
    observer_a.push_send(SendResult::Error(Errno::NETUNREACH));
    commit(&mut log, 1, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1011)
        .unwrap();
    assert_eq!(
        outbound.path_state(0).map(|state| state.0),
        Some(true),
        "A is the last path that can send"
    );
    assert!(outbound.sent_low(0).is_some());
    sent(&observer_a, 64);
    sent(&observer_b, 64);
    for now in 1012..1100 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
}

/// RP-8: room is judged after the cycle's flushes, so a path whose socket
/// takes everything never looks full, however the backend orders its
/// queues: across many cycles it skips nothing and never leaves.
#[test]
fn a_healthy_path_never_looks_full() {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b) = path(2, 0);
    sent(&observer_a, 256);
    sent(&observer_b, 256);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    // Within one term of the test log (no conductor rotates it here).
    for round in 0..4u8 {
        commit(&mut log, round * 6, 6);
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, 1000 + u64::from(round))
            .unwrap();
    }
    for _ in 0..8 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, 2000)
            .unwrap();
    }
    let sender = outbound.routed_sender().unwrap();
    assert_eq!(sender.counters(0).unwrap().skipped, 0);
    assert_eq!(sender.counters(1).unwrap().skipped, 0);
    assert_eq!(outbound.path_state(1), Some((true, false)));
    assert_eq!(seen_a.lock().unwrap().len(), 24);
    assert_eq!(seen_b.lock().unwrap().len(), 24);
}

/// ACS 17049: a path that leaves while its TX half is detached, and never
/// comes back, does not keep a close from becoming effective: on the close
/// its copies are forgotten through the guard gate. When it does come
/// back, it comes back through a reset, and no forgotten copy is sent.
#[test]
fn a_close_does_not_wait_on_a_detached_left_path() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b, rx_b) = path_rx(2, 0);
    for _ in 0..32 {
        observer_b.push_send(SendResult::Error(Errno::AGAIN));
    }
    sent(&observer_a, 64);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    outbound
        .guard(
            GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    // B blocks on its copies; then its half goes and it leaves detached.
    commit(&mut log, 0, 4);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    assert!(outbound.routed_sender().unwrap().pending(0, 1).unwrap() > 0);
    let b_half = halves.pop().unwrap();
    outbound.leave_before_serve(1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 20)
        .unwrap();
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(false));
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    for now in 30..40 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    let applied = cell.try_read().unwrap();
    // The copies are given up. The close waits for the end of their epoch.
    assert_eq!((applied.epoch, applied.in_flight), (3, 1));
    ended_b(&mut outbound).reset(BackendEpoch::FIRST);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 40)
        .unwrap();
    assert_eq!(cell.try_read().unwrap().in_flight, 0);
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
    // The leave's cancel found B detached once; the close forgot its
    // copies and attempted no more cancels on it (#350 review).
    let counters = outbound.routed_sender().unwrap().counters(1).unwrap();
    assert_eq!(counters.uncancelled, 1, "{counters:?}");
    assert!(counters.forgotten > 0, "{counters:?}");
    // B's half comes back: the route asks for a reset first.
    let calls = observer_b.send_calls();
    halves.push(b_half);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 40)
        .unwrap();
    assert!(outbound.needs_reset());
    let _rx_b = reset(&mut halves, 1, rx_b);
    for now in 50..60 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert!(!outbound.needs_reset());
    assert_eq!(observer_b.send_calls(), calls, "no forgotten copy is sent");
}

/// #355 review (2): on a close, `forget` runs before `cancel`, and only on
/// a detached route. A lent route that still holds its copies (its socket
/// blocks) is cancelled through its backend, never forgotten, and is not
/// sent to a reset.
#[test]
fn a_close_never_forgets_a_lent_routes_copies() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, _observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 64);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    outbound
        .guard(
            GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    commit(&mut log, 0, 4);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    assert!(outbound.routed_sender().unwrap().pending(0, 1).unwrap() > 0);
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    for now in 20..30 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    let counters = outbound.routed_sender().unwrap().counters(1).unwrap();
    assert_eq!(counters.forgotten, 0, "{counters:?}");
    assert!(!outbound.needs_reset(), "a healthy path is not reset");
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
    assert_eq!(cell.try_read().unwrap().in_flight, 0);
}

/// #346 review P2-3: several paths can leave in one pass, and the last live
/// one never does. Three paths each take one datagram of three (the others'
/// halves are away): each skipped two thirds, so A and B leave and C stays.
#[test]
fn several_paths_leave_in_one_pass_but_not_the_last() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    let (c, observer_c, _seen_c) = path(3, 0);
    for observer in [&observer_a, &observer_b, &observer_c] {
        sent(observer, 16);
    }
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
        (EndpointId(3), SocketAddr::from(([127, 0, 0, 3], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, false);
    outbound.set_path_policy(super::super::PathPolicy {
        skip_min_bytes: 3 * FRAME,
        ..policy()
    });
    let mut halves = [Some(a), Some(b), Some(c)];
    for (i, now) in [(0usize, 10u64), (1, 11), (2, 12)] {
        let mut present = vec![halves[i].take().unwrap()];
        commit(&mut log, u8::try_from(i).unwrap(), 1);
        let _ = outbound
            .serve_routes(&mut present, BUDGET, None, now)
            .unwrap();
        halves[i] = present.pop();
    }
    let live: Vec<bool> = (0..3)
        .map(|route| outbound.path_state(route).unwrap().0)
        .collect();
    assert_eq!(live, [false, false, true], "A and B leave, C stays");
    let mut halves: Vec<_> = halves.into_iter().flatten().collect();
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 13)
        .unwrap();
}

/// #346 review P2-4: a submit resets the stall clock. B holds the lane's
/// two first datagrams alone and is blocked for 60% of `path_lag_limit`.
/// It submits the first and, in the same cycle, still holds the next head
/// alone; blocked for 60% again, it never leaves.
#[test]
fn a_submit_resets_the_stall_clock() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 64);
    let mut halves = vec![b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    // B alone takes p0 and p1, and its socket would block (nothing
    // scripted).
    commit(&mut log, 0, 2);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1_000)
        .unwrap();
    halves.insert(0, a);
    commit(&mut log, 2, 2);
    for now in [2_000, 300_000, 601_000] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    // B submits p0: the clock resets, though B still holds p1 alone.
    observer_b.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 602_000)
        .unwrap();
    for now in [604_000, 900_000, 1_204_000] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(
        outbound.path_state(1).map(|state| state.0),
        Some(true),
        "each stall stayed under the limit"
    );
    sent(&observer_b, 64);
    for now in 1_205_000..1_205_010 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
}

/// #346 delta review (ACS 17096): a route reopened after a reset is ready
/// again. A and B block on p0, A submits it, B resets and is reopened (its
/// copies, and the one that blocked it, dropped). A alone holds p128 and
/// blocks; B, drained, holds p256: the lane waits on A, which leaves after
/// `path_lag_limit`.
#[test]
fn a_reopened_path_is_waited_on_and_the_lone_holder_leaves() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b, rx_b) = path_rx(2, 0);
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 1_000)
        .unwrap();
    observer_a.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 2_000)
        .unwrap();
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 0), Some(0));
    let _rx_b = reset(&mut halves, 1, rx_b);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 3_000)
        .unwrap();
    let b_half = halves.remove(1);
    commit(&mut log, 1, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 4_000)
        .unwrap();
    halves.push(b_half);
    commit(&mut log, 2, 1);
    sent(&observer_b, 64);
    for now in (5_000..1_000_000).step_by(100_000) {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(0).map(|state| state.0), Some(true));
    for now in (1_100_000..1_500_000).step_by(100_000) {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(
        outbound.path_state(0).map(|state| state.0),
        Some(false),
        "A held the lane alone past the limit"
    );
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    assert!(observer_b.send_calls() > 0, "B resumes");
}

/// #346 review P2-2: a shared bottleneck evicts no path. B submits p0 and
/// A blocks on it; B alone takes p1 and blocks too. B holds the lane's head
/// alone, but A, which holds later copies, is blocked as well: neither
/// leaves, however long both sockets would block.
#[test]
fn a_shared_bottleneck_evicts_no_path() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    observer_b.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    outbound.set_path_policy(policy());
    commit(&mut log, 0, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 500)
        .unwrap();
    outbound.withhold_route(0, 1);
    commit(&mut log, 1, 1);
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 700)
        .unwrap();
    commit(&mut log, 2, 2);
    for now in (1_000..3_000_000).step_by(100_000) {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.path_state(0).map(|state| state.0), Some(true));
    assert_eq!(outbound.path_state(1).map(|state| state.0), Some(true));
    sent(&observer_a, 64);
    sent(&observer_b, 64);
    for now in 3_000_000..3_000_010 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
}

mod validation;

/// A routed publication, its two paths' halves and their sockets.
type SealedRouted = (
    Box<Outbound>,
    Vec<(EndpointId, Half<Scripted>)>,
    [ScriptedSocket; 2],
);

/// A removed routed publication's sealed lane, sent on A, and on B when
/// `b_sends` (else B's socket blocks, so B still holds its copies): the
/// test log's publication released and its seal positioned.
fn sealed_routed(b_sends: bool) -> SealedRouted {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 32);
    if b_sends {
        sent(&observer_b, 32);
    }
    let mut halves = vec![a, b];
    let (mut outbound, mut log) = routed(0);
    commit(&mut log, 0, 2);
    for now in 0..4 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    log.publications.clear();
    log.conductors[0].seal().unwrap();
    let _ = log.conductors[0].duty_cycle().unwrap();
    for now in 4..8 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    outbound.begin_removal(1, 1_000, 100);
    (outbound, halves, [observer_a, observer_b])
}

/// ACS 17249: a removed routed publication's drained lane sends its EOS on
/// every live path, counted once, and repeats it at its cadence.
#[test]
fn a_removed_routed_lane_sends_its_eos_on_every_path() {
    let (mut outbound, mut halves, [observer_a, observer_b]) = sealed_routed(true);
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!(step.sent, 1, "{step:?}");
    assert_eq!(observer_a.send_calls(), calls.0 + 1, "EOS on A");
    assert_eq!(observer_b.send_calls(), calls.1 + 1, "EOS on B");
    // Not due again before the cadence; due after it.
    assert_eq!(outbound.serve_removal_routes(&mut halves, 50).sent, 0);
    assert_eq!(outbound.serve_removal_routes(&mut halves, 110).sent, 1);
    assert_eq!(observer_b.send_calls(), calls.1 + 2);
    // The linger runs in full from the first EOS.
    assert!(!outbound.serve_removal_routes(&mut halves, 900).drained);
    assert!(outbound.serve_removal_routes(&mut halves, 1_010).drained);
}

/// ACS 17249: a path whose TX half is detached, still holding its copies
/// of the lane, neither holds the drain nor gets the EOS; the other path
/// sends it. #391 review P3: once B is back, still holding its copies, no
/// repeat goes anywhere, so B's EOS never precedes its DATA; once its
/// copies have left, the next repeat reaches B too.
#[test]
fn a_detached_path_does_not_hold_the_eos() {
    let (mut outbound, mut halves, [observer_a, observer_b]) = sealed_routed(false);
    assert!(outbound.routed_sender().unwrap().pending(0, 1).unwrap() > 0);
    let b_half = halves.pop().unwrap();
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!(step.sent, 1, "{step:?}");
    assert_eq!(observer_a.send_calls(), calls.0 + 1);
    assert_eq!(observer_b.send_calls(), calls.1, "B is detached");
    // B back with its copies still held: past the cadence, no repeat on
    // either path.
    halves.push(b_half);
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let step = outbound.serve_removal_routes(&mut halves, 110);
    assert_eq!(step.sent, 0, "{step:?}");
    assert_eq!(
        (observer_a.send_calls(), observer_b.send_calls()),
        calls,
        "no repeat while B holds copies"
    );
    // B's copies leave; the next repeat reaches both paths.
    sent(&observer_b, 32);
    for now in 111..120 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.routed_sender().unwrap().pending(0, 1), Some(0));
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let _ = outbound.take_first_sends();
    let step = outbound.serve_removal_routes(&mut halves, 220);
    assert_eq!(step.sent, 1, "{step:?}");
    let ends_turns_on = [Some(EndpointId(1)), Some(EndpointId(2)), None, None];
    assert_eq!(outbound.take_first_sends(), ends_turns_on);
    assert_eq!(observer_a.send_calls(), calls.0 + 1, "the repeat on A");
    assert_eq!(observer_b.send_calls(), calls.1 + 1, "the repeat on B");
}

/// ACS 17249: a live path still holding its copies (its socket blocks)
/// holds the drain: no EOS on any path, and at the drain bound the lane
/// is given up, counted undrained, and the linger still ends.
#[test]
fn a_blocked_path_holds_the_drain_until_the_bound() {
    let (mut outbound, mut halves, [observer_a, observer_b]) = sealed_routed(false);
    assert!(outbound.routed_sender().unwrap().pending(0, 1).unwrap() > 0);
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!((step.sent, step.gave_up), (0, false), "{step:?}");
    assert_eq!(
        observer_a.send_calls(),
        calls.0,
        "no EOS while B holds copies"
    );
    let step = outbound.serve_removal_routes(&mut halves, 1_010);
    assert_eq!(step.sent, 0, "{step:?}");
    assert!(step.gave_up && step.drained, "{step:?}");
    // B's socket takes its copies again, so its half drops with nothing
    // pending.
    sent(&observer_b, 32);
    for now in 1_011..1_020 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
}

/// ACS 17249: a path out of the live set neither holds the drain nor gets
/// the EOS; the live path sends it.
#[test]
fn a_path_out_of_the_live_set_does_not_hold_the_eos() {
    let (mut outbound, mut halves, [observer_a, observer_b]) = sealed_routed(false);
    outbound.leave_before_serve(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 9).unwrap();
    assert_eq!(outbound.path_state(1), Some((false, false)), "B left");
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!(step.sent, 1, "{step:?}");
    assert_eq!(observer_a.send_calls(), calls.0 + 1);
    assert_eq!(
        observer_b.send_calls(),
        calls.1,
        "no EOS to a path that left"
    );
}

/// ACS 17249: a lane whose guard closed sends no EOS on any path (GC-6),
/// and its linger still runs to the end.
#[test]
fn a_closed_guard_sends_no_eos_on_any_path() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (mut outbound, mut halves, [observer_a, observer_b]) = sealed_routed(true);
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    outbound
        .guard(
            GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::new(AppliedEpoch::new()),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 9).unwrap();
    let calls = (observer_a.send_calls(), observer_b.send_calls());
    assert_eq!(outbound.serve_removal_routes(&mut halves, 10).sent, 0);
    assert_eq!(
        (observer_a.send_calls(), observer_b.send_calls()),
        calls,
        "no EOS leaves a closed lane"
    );
    assert!(outbound.serve_removal_routes(&mut halves, 1_010).drained);
}

/// karyos#1622: a removal whose guard closed is counted as such alone, also
/// when the EOS had failed on one path before.
#[test]
fn a_guard_that_closes_after_a_failed_eos_counts_alone() {
    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (mut outbound, mut halves, [_, observer_b]) = sealed_routed(false);
    // Just its two copies: the next result is that of its EOS.
    sent(&observer_b, 2);
    for _ in 0..3 {
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 8).unwrap();
    }
    assert_eq!(observer_b.remaining_sends(), 0);
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    outbound
        .guard(
            GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::new(AppliedEpoch::new()),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 9).unwrap();
    observer_b.push_send(SendResult::Error(Errno::ACCES));
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!((step.sent, observer_b.remaining_sends()), (1, 0));
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let step = outbound.serve_removal_routes(&mut halves, 110);
    assert!(step.guard_closed && !step.unsent);
    let step = outbound.serve_removal_routes(&mut halves, 1_110);
    assert!(step.drained && !step.unsent);
}

/// #354 review P3-6: a routed publication reports, per path, the route
/// and lane queues it opened on that path's endpoint, for its removal to
/// close; a route never opened reports none.
#[test]
fn a_routed_publication_reports_what_it_opened_per_path() {
    use karyos_io::backend::TxBackend;

    let (outbound, mut halves, _observers) = sealed_routed(true);
    let mut opened = Vec::new();
    outbound.opened_resources(|held| opened.push(held));
    let endpoints: Vec<_> = opened.iter().map(|held| held.endpoint).collect();
    assert_eq!(endpoints, [halves[0].0, halves[1].0]);
    for held in &opened {
        let (_, Half::Tx(tx)) = halves
            .iter_mut()
            .find(|(endpoint, _)| *endpoint == held.endpoint)
            .unwrap()
        else {
            panic!("a TX half");
        };
        assert!(tx.route_info(held.route).is_ok());
        let lanes: Vec<_> = held.queues[..4].iter().flatten().collect();
        assert_eq!(lanes.len(), 1, "one lane queue");
        assert!(tx.claim_tx(*lanes[0], 32).is_ok());
    }
    // A routed publication never opened reports nothing.
    let (fresh, _log) = routed(0);
    let mut none = Vec::new();
    fresh.opened_resources(|held| none.push(held));
    assert!(none.is_empty());
}

/// A guarded publication over two paths, of `burst` messages and one more
/// per second, with a first datagram of messages of `first` bytes in B's
/// queue alone, and eight more on both. The first has come back unsent: at
/// B's reset, or as B left the live set (`leaves`). A's socket, which takes
/// `sends` datagrams, sent what the rate allows.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn unsent_rig(
    burst: u64,
    first: &[usize],
    leaves: bool,
    sends: usize,
) -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    ScriptedSocket,
    Seen,
    SocketsRx<ScriptedSocket>,
    u64,
) {
    let config = crate::agents::repair::RepairConfig::default();
    unsent_rig_of((message_rate(burst), 1, config), leaves, sends, |log| {
        for length in first {
            let _ = log.publications[0]
                .append(&vec![0; *length], AppendOptions::default())
                .unwrap();
        }
    })
}

/// One message per second, `burst` at once.
fn message_rate(burst: u64) -> karyos_sys::rate_limit::RatePolicy {
    karyos_sys::rate_limit::RatePolicy {
        messages: karyos_sys::rate_limit::Rate {
            per_second: 1,
            burst,
        },
        bytes: None,
    }
}

/// [`unsent_rig`] with `lanes` lanes under `rate`, whose lane 0 holds what
/// `first` appended.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn unsent_rig_of(
    (rate, lanes, config): (
        karyos_sys::rate_limit::RatePolicy,
        u8,
        crate::agents::repair::RepairConfig,
    ),
    leaves: bool,
    sends: usize,
    first: impl FnOnce(&mut TestLog),
) -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    ScriptedSocket,
    Seen,
    SocketsRx<ScriptedSocket>,
    u64,
) {
    use karyos_sys::sync::Ordering;

    let (a, observer_a, seen_a) = path(1, 0);
    let (b, _observer_b, _seen_b, rx_b) = path_rx(2, 256);
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, lanes, true);
    outbound
        .enable_repair(&config, TERM.term_length, repair_identity())
        .unwrap();
    if leaves {
        outbound.set_path_policy(policy());
    }
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let spec = GuardSpec {
        lease: None,
        handoff_bound: 0,
        word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
        cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
        epoch: 2,
        empty_since: None,
        rate: Some(rate),
        reserve: None,
        policy: None,
        frontier: Default::default(),
    };
    outbound.guard(spec, 0).unwrap();
    // Only B is there for the first datagram: A skips it, B's socket blocks.
    // Before a reset B exposes nothing: what it exposed may have left, and its
    // tokens would stay (karyos#1664).
    let budget = if leaves {
        BUDGET
    } else {
        Budget { bytes: 0, work: 0 }
    };
    let mut halves = vec![b];
    first(&mut log);
    let _ = outbound
        .serve_routes(&mut halves, budget, None, 10)
        .unwrap();
    halves.insert(0, a);
    commit(&mut log, 1, 8);
    let _ = outbound
        .serve_routes(&mut halves, budget, None, 20)
        .unwrap();
    assert!(seen_a.lock().unwrap().is_empty(), "the lane waits on B");
    let (rx_b, now) = if leaves {
        (rx_b, 1_000_100)
    } else {
        (reset(&mut halves, 1, rx_b), 30)
    };
    sent(&observer_a, sends);
    for now in now..now + 8 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    (outbound, log, halves, observer_a, seen_a, rx_b, now + 8)
}

/// karyos#1635: a datagram that no path sent leaves for the first time as a
/// repair, so it waits for the rate and pays it, once for all paths. A
/// repair of one that was sent waits for neither.
#[test]
fn a_repair_of_a_datagram_no_path_sent_pays_the_rate() {
    use crate::agents::repair::NakOutcome;
    use crate::repair::scheduler::RepairBudget;

    for leaves in [false, true] {
        let (mut outbound, _log, mut halves, _observer_a, seen_a, _rx_b, now) =
            unsent_rig(2, &[1000], leaves, 64);
        let first = |seen: &Seen| -> Vec<u8> {
            let seen = seen.lock().unwrap();
            seen.iter().map(|datagram| datagram[40]).collect()
        };
        assert_eq!(first(&seen_a), [1, 2], "the burst");
        let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
        assert_eq!(tokens(&outbound), Some(0));
        let mut sent_nak = first_nak();
        sent_nak.range.start = FRAME;
        for nak in [first_nak(), sent_nak] {
            assert_eq!(
                outbound.nak_on(&nak, MEMBER, (0, true), now),
                NakOutcome::Queued
            );
        }
        for now in now..now + 4 {
            let _ = outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), now);
        }
        assert_eq!(first(&seen_a), [1, 2, 1], "leaves {leaves}");
        // Two tokens later it goes, for one of them.
        let now = now + 2_000_000_000;
        let served = outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), now);
        assert_eq!(served, 1);
        assert_eq!(first(&seen_a), [1, 2, 1, 0]);
        assert_eq!(tokens(&outbound), Some(1));
    }
}

/// A repair the kernel refuses on every path keeps its tokens, and goes
/// later.
#[test]
fn an_unsent_repair_that_no_path_takes_is_not_charged() {
    use crate::repair::scheduler::RepairBudget;

    let (mut outbound, _log, mut halves, observer_a, seen_a, _rx_b, now) =
        unsent_rig(2, &[1000], false, 2);
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), now);
    assert_eq!(observer_a.remaining_sends(), 0);
    let now = now + 2_000_000_000;
    let mut serve = |outbound: &mut Outbound| {
        let mut budget = RepairBudget::default();
        let served = outbound.serve_repair_routes(&mut halves, &mut budget, now);
        (served, outbound.guard_gate().unwrap().message_tokens())
    };
    assert_eq!(serve(&mut outbound), (0, Some(2)));
    assert_eq!(seen_a.lock().unwrap().len(), 3, "offered to the kernel");
    sent(&observer_a, 1);
    assert_eq!(serve(&mut outbound), (1, Some(1)));
}

/// A repair never holds more messages than the rate grants at once: it
/// would wait for good.
#[test]
fn an_unsent_datagram_of_more_messages_than_the_burst_goes_in_parts() {
    use crate::repair::scheduler::RepairBudget;

    let (mut outbound, _log, mut halves, _observer_a, seen_a, _rx_b, now) =
        unsent_rig(2, &[32, 32, 32], false, 64);
    let mut nak = first_nak();
    nak.range.length = 3 * 64;
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
    let before = seen_a.lock().unwrap().len();
    for second in 1..=4 {
        let now = now + second * 1_000_000_000;
        let _ = outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), now);
    }
    let lengths: Vec<usize> = seen_a.lock().unwrap()[before..]
        .iter()
        .map(Vec::len)
        .collect();
    assert_eq!(lengths, [128, 64]);
}

/// The range that no path sent ends once every receiver consumed it.
#[test]
fn a_consumed_datagram_is_unsent_no_longer() {
    let (mut outbound, _log, mut halves, _observer_a, _seen_a, _rx_b, now) =
        unsent_rig(2, &[1000], false, 2);
    let unsent = |outbound: &Outbound| outbound.guard_gate().unwrap().unsent(0, 0, FRAME);
    assert_eq!(unsent(&outbound), Some((0, FRAME)));
    for (consumed, left) in [(0, Some((0, FRAME))), (FRAME, None)] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, Some(&[consumed]), now)
            .unwrap();
        assert_eq!(unsent(&outbound), left);
    }
}

/// A late handoff of a repair that is a first exposure is a breach of the
/// lease, as a first send's. It is late by the time since its check: the send
/// alone is within the bound (karyos#1699).
#[test]
fn a_late_first_exposure_as_a_repair_is_a_breach() {
    use crate::repair::scheduler::RepairBudget;
    use karyos_sys::guard_lease::{LeaseCell, LeaseState};

    let (mut outbound, _log, mut halves, observer_a, _seen_a, _rx_b, now) =
        unsent_rig(3, &[1000], false, 2);
    let lease = Arc::new(LeaseCell::new());
    lease.write(&karyos_sys::sync::AtomicU64::new(0), |_, state| {
        let cutoff = Some(u64::MAX);
        let latched = false;
        (
            LeaseState {
                cutoff,
                latched,
                ..state
            },
            (),
        )
    });
    let gate = outbound.guard_gate_mut().unwrap();
    gate.set_lease(Some(Arc::clone(&lease)), 50);
    gate.set_lease_clock(|| 5);
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), now);
    observer_a.push_monotonic_ns(&[60, 70]);
    sent(&observer_a, 1);
    let mut budget = RepairBudget::default();
    let served = outbound.serve_repair_routes(&mut halves, &mut budget, now + 3_000_000_000);
    assert_eq!(served, 1);
    assert!(outbound.guard_gate().unwrap().breached());
    assert_eq!(lease.breaches().1.t0, 5, "the time of the check");
}

/// karyos#1635: a repair whose cost is more than the rate gives between two
/// first sends still leaves, in messages and in bytes: first sends of every
/// lane wait behind it, and go on after it.
#[test]
fn a_repair_gets_the_tokens_it_waits_for() {
    use crate::repair::scheduler::RepairBudget;
    use karyos_sys::rate_limit::{Rate, RatePolicy};

    let bytes = RatePolicy {
        messages: Rate {
            per_second: 1_000,
            burst: 1_000,
        },
        bytes: Some(Rate {
            per_second: 1_100,
            burst: 1_408,
        }),
    };
    for (rate, first, length) in [
        (message_rate(2), &[32usize, 32][..], 128),
        (bytes, &[1300][..], 1_344),
    ] {
        let config = crate::agents::repair::RepairConfig::default();
        let (mut outbound, mut log, mut halves, observer_a, seen_a, _rx_b, now) =
            unsent_rig_of((rate, 2, config), true, 64, |log| {
                for length in first {
                    let _ = log.publications[0]
                        .append(&vec![0; *length], AppendOptions::default())
                        .unwrap();
                }
            });
        let mut nak = first_nak();
        nak.range.length = length;
        let begin = seen_a.lock().unwrap().len();
        let (mut on_1, mut committed, mut left) = (0u64, 0u64, None);
        for tick in 0..200u64 {
            let now = now + tick * 100_000_000;
            sent(&observer_a, 1);
            if committed < on_1 + 6 {
                let _ = log.publications[1]
                    .append(&[99; 1000], AppendOptions::default())
                    .unwrap();
                committed += 1;
            }
            let _ = log.conductors[1].duty_cycle();
            if left.is_none() && tick % 5 == 0 {
                let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
            }
            let mut budget = RepairBudget::default();
            if outbound.serve_repair_routes(&mut halves, &mut budget, now) > 0 {
                left = left.or(Some(tick));
            }
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, Some(&[0, on_1 * FRAME]), now)
                .unwrap();
            let seen = seen_a.lock().unwrap();
            on_1 = seen.iter().filter(|datagram| datagram[40] == 99).count() as u64;
        }
        let left = left.expect("the repair left");
        assert!(left <= 25, "{left} tenths of a second");
        let firsts = seen_a.lock().unwrap().len() - begin - 1;
        assert!(firsts >= 14 && on_1 > 0, "{firsts} first sends, {on_1}");
    }
}

/// A publication of two lanes and two messages at once, `unsent_rig_of`'s,
/// whose lane 0 lacks a repair of two messages and lane 1 one of one
/// message, and whose lane 0 has more first sends than the rate pays for.
/// The repair of lane 0 was asked for with one token in the bucket, so it
/// waits. Returns the time of that.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn waiting_rig(
    (loads, sends): (u32, usize),
    one: impl FnOnce(&mut Outbound, &mut Vec<(EndpointId, Half<Scripted>)>, u64) -> u64,
) -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    ScriptedSocket,
    Seen,
    u64,
) {
    use crate::repair::scheduler::RepairBudget;

    let config = crate::agents::repair::RepairConfig::default();
    let (mut outbound, mut log, mut halves, observer_a, seen_a, _rx_b, mut now) =
        unsent_rig_of((message_rate(2), 2, config), true, sends, |log| {
            for (lane, length) in [(0, 32), (0, 32), (1, 1000)] {
                let _ = log.publications[lane]
                    .append(&vec![0; length], AppendOptions::default())
                    .unwrap();
            }
        });
    // Lane 1's first datagram is below its frontier already, given back when
    // B left (karyos#1661): only a later one that is sent moves it further.
    assert_eq!(outbound.submitted_high(1), Some(FRAME));
    let _ = log.publications[1]
        .append(&[99; 1000], AppendOptions::default())
        .unwrap();
    while outbound.submitted_high(1) == Some(FRAME) {
        now += SECOND;
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        assert!(now < 20 * SECOND, "lane 0 has nothing left before it");
    }
    commit(&mut log, 9, 8);
    assert_eq!(outbound.submitted_high(1), Some(2 * FRAME));
    let guard = outbound.guard_gate().unwrap();
    assert_eq!(guard.message_tokens(), Some(0), "first sends took them");
    assert_eq!(guard.unsent(0, 0, 128), Some((0, 128)));
    assert_eq!(guard.unsent(1, 0, FRAME), Some((0, FRAME)));
    let now = one(&mut outbound, &mut halves, now) + SECOND;
    let mut nak = first_nak();
    nak.range.length = 128;
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
    // With `loads` probes the round finds that the rate cannot pay, and
    // stops on lane 1.
    let mut budget = RepairBudget {
        loads,
        ..RepairBudget::default()
    };
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, now),
        0
    );
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, now)
        .unwrap();
    assert_eq!(outbound.guard_gate().unwrap().message_tokens(), Some(1));
    (outbound, log, halves, observer_a, seen_a, now)
}

const SECOND: u64 = 1_000_000_000;

/// The NAK of lane 1's datagram in [`waiting_rig`].
fn lane_1_nak() -> karyos_protocol::network::Nak {
    let mut nak = first_nak();
    nak.range.lane = karyos_protocol::frame::Lane::try_new(1).unwrap();
    nak
}

/// karyos#1644: as with one path, a lane that the rate holds is held at the
/// probe, not denied at a flush of each path.
#[test]
fn the_rate_holds_a_lane_of_several_paths_at_its_probe() {
    use karyos_sys::sync::Ordering;

    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    sent(&observer_a, 8);
    sent(&observer_b, 8);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 2, false);
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let spec = GuardSpec {
        lease: None,
        handoff_bound: 0,
        word: word as Arc<dyn karyos_client::SharedWords>,
        cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
        epoch: 2,
        empty_since: None,
        rate: Some(message_rate(1)),
        reserve: None,
        policy: None,
        frontier: Default::default(),
    };
    outbound.guard(spec, 0).unwrap();
    for publication in &mut log.publications {
        for _ in 0..2 {
            let _ = publication
                .append(&[1; 1000], AppendOptions::default())
                .unwrap();
        }
    }
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    let checks = |outbound: &Outbound| outbound.guard_gate().unwrap().counts().checks;
    let before = checks(&outbound);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(checks(&outbound), before, "no flush without a token");
    let sender = outbound.routed_sender().unwrap();
    assert!(sender.drr().waiting().is_some());
}

/// karyos#1635: a round of repairs that its budget ends before it comes to
/// the repair that waits for the rate does not end that wait: no first send
/// takes the tokens, whether the round went to a repair that is free or to
/// one that the rate could pay for.
#[test]
fn a_round_that_its_budget_ends_leaves_the_wait_of_a_repair() {
    use crate::repair::scheduler::RepairBudget;

    for free in [false, true] {
        let (mut outbound, _log, mut halves, _observer_a, seen_a, now) =
            waiting_rig((if free { 3 } else { 2 }, 64), |outbound, halves, now| {
                if !free {
                    return now;
                }
                // Lane 1's repair leaves here, so it is free from now on.
                let now = now + SECOND;
                let _ = outbound.nak_on(&lane_1_nak(), MEMBER, (0, true), now);
                let mut budget = RepairBudget::default();
                assert_eq!(outbound.serve_repair_routes(halves, &mut budget, now), 1);
                now
            });
        let before = seen_a.lock().unwrap().len();
        // The bucket holds one token more for the repair that is not free.
        let now = now + if free { SECOND / 2 } else { SECOND };
        let _ = outbound.nak_on(&lane_1_nak(), MEMBER, (0, true), now);
        let held = |outbound: &Outbound| outbound.guard_gate().unwrap().counts().rate_held;
        let asked = held(&outbound);
        let mut budget = RepairBudget {
            bytes: FRAME,
            ..RepairBudget::default()
        };
        assert_eq!(
            outbound.serve_repair_routes(&mut halves, &mut budget, now),
            1
        );
        assert_eq!(held(&outbound), asked, "the round did not come to it");
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
        assert_eq!(tokens(&outbound), Some(1), "free {free}: kept");
        assert_eq!(seen_a.lock().unwrap().len(), before + 1, "free {free}");
        // It leaves with the next token, and first sends go on after it.
        let now = now + SECOND;
        let mut budget = RepairBudget::default();
        assert_eq!(
            outbound.serve_repair_routes(&mut halves, &mut budget, now),
            1
        );
        assert_eq!(seen_a.lock().unwrap().last().unwrap().len(), 128);
        assert_eq!(tokens(&outbound), Some(0));
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now + SECOND)
            .unwrap();
        assert_eq!(seen_a.lock().unwrap().len(), before + 3, "free {free}");
    }
}

/// karyos#1635: the wait of a repair ends with the repair: once its
/// receivers consumed what it holds, or its jobs are cancelled, first sends
/// go on.
#[test]
fn the_wait_of_a_repair_ends_with_it() {
    use crate::repair::scheduler::RepairBudget;

    for consumed in [false, true] {
        let (mut outbound, _log, mut halves, _observer_a, seen_a, now) =
            waiting_rig((2, 64), |_, _, now| now);
        let before = seen_a.lock().unwrap().len();
        if consumed {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, Some(&[128, 0]), now)
                .unwrap();
            assert_eq!(seen_a.lock().unwrap().len(), before, "until a round");
            let mut budget = RepairBudget::default();
            let _ = outbound.serve_repair_routes(&mut halves, &mut budget, now);
        } else {
            assert_eq!(outbound.cancel_repairs(), 1);
        }
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        let guard = outbound.guard_gate().unwrap();
        assert_eq!(guard.message_tokens(), Some(0), "consumed {consumed}");
        assert!(seen_a.lock().unwrap().len() > before);
    }
}

/// karyos#1732: a repair that waited, and that the rate can pay for now, holds up
/// no first send when no path takes it: for lack of room, by the error of an
/// earlier datagram, or as it is, as too large (karyos#1635). It takes its turn
/// again once it is the rate that it waits for.
#[test]
fn a_refused_repair_holds_up_no_first_send() {
    use crate::repair::scheduler::RepairBudget;

    for errno in [
        Errno::AGAIN,
        Errno::NOBUFS,
        Errno::INTR,
        Errno::CONNREFUSED,
        Errno::MSGSIZE,
    ] {
        let (mut outbound, _log, mut halves, observer_a, seen_a, now) =
            waiting_rig((2, 6), |_, _, now| now);
        assert_eq!(observer_a.remaining_sends(), 0);
        let now = now + SECOND;
        observer_a.push_send(SendResult::Error(errno));
        let mut budget = RepairBudget::default();
        let served = outbound.serve_repair_routes(&mut halves, &mut budget, now);
        assert_eq!(served, 0, "{errno:?}");
        let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
        assert_eq!(tokens(&outbound), Some(2), "{errno:?}: given back");
        sent(&observer_a, 8);
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        assert_eq!(tokens(&outbound), Some(0), "{errno:?}: first sends");
        // One token does not pay for its two messages, and two do.
        for (second, left) in [(1, 1), (2, 0)] {
            let now = now + second * SECOND;
            let mut budget = RepairBudget::default();
            let served = outbound.serve_repair_routes(&mut halves, &mut budget, now);
            assert_eq!(served, u32::from(left == 0), "{errno:?}");
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
            assert_eq!(tokens(&outbound), Some(left), "{errno:?}: its turn");
        }
        assert_eq!(seen_a.lock().unwrap().last().unwrap().len(), 128);
    }
}

/// karyos#1635: a policy that lowers the burst below a repair that waits does
/// not leave it waiting: it is cut to the new burst, and first sends go on
/// after it.
#[test]
fn a_repair_that_waits_goes_in_parts_under_a_lower_burst() {
    use crate::repair::scheduler::RepairBudget;

    let (mut outbound, _log, mut halves, _observer_a, seen_a, now) =
        waiting_rig((2, 64), |_, _, now| now);
    let slot = Arc::new(karyos_client::HeapWords::zeroed(16));
    karyos_sys::rate_policy_slot::publish(slot.words(), 0, 1, &message_rate(1));
    let guard = outbound.guard_gate_mut().unwrap();
    guard.set_policy_slot(slot as Arc<dyn karyos_client::SharedWords>);
    let before = seen_a.lock().unwrap().len();
    for second in 0..3 {
        let now = now + second * SECOND;
        let mut budget = RepairBudget::default();
        let _ = outbound.serve_repair_routes(&mut halves, &mut budget, now);
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    let lengths: Vec<usize> = seen_a.lock().unwrap()[before..]
        .iter()
        .map(Vec::len)
        .collect();
    assert_eq!(lengths[..2], [64, 64], "the repair");
    assert_eq!(lengths.len(), 3, "a first send");
}

/// karyos#1635: a datagram that left as a repair is one that was sent: when
/// it is asked for again it costs nothing, waits for nothing and holds up no
/// first send, wherever it lies among those that were not sent.
#[test]
fn a_repair_that_left_is_free_when_asked_for_again() {
    use crate::repair::scheduler::RepairBudget;

    for leaves in [false, true] {
        let (mut outbound, _log, mut halves, observer_a, seen_a, _rx_b, now) =
            unsent_rig(2, &[1000, 1000, 1000], leaves, 64);
        let mut nak = first_nak();
        nak.range.start = FRAME;
        let start = now + 1_000_000_000;
        let mut sends = Vec::new();
        for round in 0..100u64 {
            let now = start + round * 10_000_000;
            sent(&observer_a, 2);
            let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
            let mut budget = RepairBudget::default();
            sends.push(outbound.serve_repair_routes(&mut halves, &mut budget, now));
            assert_eq!(outbound.guard_gate().unwrap().message_tokens(), Some(0));
        }
        assert_eq!(sends, [1; 100], "leaves {leaves}");
        let guard = outbound.guard_gate().unwrap();
        assert_eq!(guard.unsent(0, FRAME, 2 * FRAME), None);
        assert_eq!(guard.unsent(0, 0, FRAME), Some((0, FRAME)));
        assert_eq!(
            guard.unsent(0, 2 * FRAME, 3 * FRAME),
            Some((2 * FRAME, 3 * FRAME))
        );
        // First sends take the tokens that come meanwhile.
        let before = seen_a.lock().unwrap().len();
        for second in 2..5 {
            let now = start + second * 1_000_000_000;
            let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
            let mut budget = RepairBudget::default();
            let served = outbound.serve_repair_routes(&mut halves, &mut budget, now);
            assert_eq!(served, 1);
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
        let after = seen_a.lock().unwrap().len();
        assert!(
            after >= before + 6,
            "leaves {leaves}: {} left",
            after - before
        );
    }
}

/// karyos#1635: the canonical record of an aborted block starts no message,
/// as a repair as in a first send.
#[test]
fn an_unsent_canonical_record_costs_no_message() {
    use crate::repair::scheduler::RepairBudget;
    use karyos_sys::log_buffer::ClaimOutcome;

    let config = crate::agents::repair::RepairConfig::default();
    let (mut outbound, _log, mut halves, _observer_a, _seen_a, _rx_b, now) =
        unsent_rig_of((message_rate(2), 1, config), false, 64, |log| {
            let claimed = log.publications[0]
                .try_claim(100, AppendOptions::default())
                .unwrap();
            let ClaimOutcome::Claimed(claim) = claimed else {
                panic!("not claimed");
            };
            claim.abort();
        });
    let mut nak = first_nak();
    nak.range.length = 160;
    let guard = outbound.guard_gate().unwrap();
    assert_eq!(guard.message_tokens(), Some(0));
    assert_eq!(guard.unsent(0, 0, 160), Some((0, 160)));
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
    let served = outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), now);
    assert_eq!(served, 1);
}

/// karyos#1635: what lies below the retention floor cannot be repaired, so
/// the gate names it no more, also with no receiver that reports.
#[test]
fn what_is_no_longer_retained_is_unsent_no_longer() {
    let config = crate::agents::repair::RepairConfig {
        retransmit_window: Some(4 * 1056),
        ..Default::default()
    };
    let (mut outbound, mut log, mut halves, observer_a, _seen_a, _rx_b, now) =
        unsent_rig_of((message_rate(64), 1, config), true, 64, |log| {
            let _ = log.publications[0]
                .append(&[0; 1000], AppendOptions::default())
                .unwrap();
        });
    sent(&observer_a, 64);
    let unsent = |outbound: &Outbound| outbound.guard_gate().unwrap().unsent(0, 0, FRAME);
    assert_eq!(unsent(&outbound), Some((0, FRAME)));
    for now in now..now + 8 {
        let _ = log.conductors[0].duty_cycle();
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert!(outbound.readers()[0].floor() >= FRAME);
    assert_eq!(unsent(&outbound), None);
}

/// karyos#1635: a repair that the gate has no room to note waits alone, its
/// tokens unspent, and goes once the lane has fewer unsent ranges.
#[test]
fn a_repair_that_cannot_be_noted_waits_alone() {
    // Both notes are bounded: the one of what left, and with repairs of unknown
    // exposure only the one of what was paid for.
    for left in [true, false] {
        cannot_be_noted_waits_alone(left);
    }
}

fn cannot_be_noted_waits_alone(left: bool) {
    use crate::repair::scheduler::RepairBudget;

    let (mut outbound, _log, mut halves, _observer_a, _seen_a, _rx_b, now) =
        unsent_rig(2, &[1000, 1000, 1000], false, 64);
    let now = now + 1_000_000_000;
    let gate = outbound.guard_gate_mut().unwrap();
    for at in 0..63 {
        gate.repaired(0, (2 * at + 1, 2 * at + 2), left);
    }
    let mut nak = first_nak();
    nak.range.start = FRAME;
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
    let mut serve = |outbound: &mut Outbound| {
        let mut budget = RepairBudget::default();
        let served = outbound.serve_repair_routes(&mut halves, &mut budget, now);
        let gate = outbound.guard_gate().unwrap();
        (served, gate.message_tokens(), gate.counts().rate_held)
    };
    let held = outbound.guard_gate().unwrap().counts().rate_held;
    assert_eq!(serve(&mut outbound), (0, Some(1), held));
    outbound.guard_gate_mut().unwrap().consumed(0, 2);
    assert_eq!(serve(&mut outbound), (1, Some(0), held));
}

/// karyos#1638, over redundant paths: a datagram never starts more messages
/// than the burst, and carries as many as it allows.
#[test]
fn no_datagram_starts_more_messages_than_the_burst() {
    let config = crate::agents::repair::RepairConfig::default();
    let (mut outbound, mut log, mut halves, observer_a, seen_a, _rx_b, now) =
        unsent_rig_of((message_rate(3), 1, config), true, 64, |log| {
            let _ = log.publications[0]
                .append(&[0; 1000], AppendOptions::default())
                .unwrap();
        });
    // Its eight datagrams of the rig, then seven small messages.
    for _ in 0..7 {
        let _ = log.publications[0]
            .append(&[77; 32], AppendOptions::default())
            .unwrap();
    }
    for second in 1..=16 {
        sent(&observer_a, 4);
        let now = now + second * 1_000_000_000;
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    let seen = seen_a.lock().unwrap();
    let small: Vec<usize> = seen
        .iter()
        .filter(|datagram| datagram[40] == 77)
        .map(Vec::len)
        .collect();
    assert_eq!(small, [192, 192, 64]);
}

/// karyos#1634: a copy dropped at its flush moves the lane's frontier and its
/// path's, and is no datagram sent; the lane's frontier shows it after the
/// cycle.
#[test]
fn a_dropped_copy_moves_the_frontier_and_is_not_sent() {
    use karyos_io::backend::{BackendEpoch, SubmissionId, TxTicket};
    use karyos_io::lanes::{LaneGate, Left, Staged};

    let ((founding, first, _), (other, second, _)) = (path(1, 0), path(2, 0));
    let mut halves = [founding, other];
    let routes = [
        (EndpointId(1), "127.0.0.1:41001".parse().unwrap()),
        (EndpointId(2), "127.0.0.1:41002".parse().unwrap()),
    ];
    let (mut outbound, _log) = outbound_routed(&routes, ALIAS, TERM, 1, false);
    let ticket = TxTicket::new(SubmissionId::new(
        InstanceId::FIRST,
        BackendEpoch::FIRST,
        1,
        std::num::NonZeroU64::MIN,
    ));
    let staged = Staged {
        ticket,
        charge: 64,
        len: 64,
    };
    let routed = outbound.routed.as_deref_mut().unwrap();
    routed.tracks[0].staged[1].push_back((ticket, 0, 64));
    let mut gate = super::RoutedGate {
        tracks: &mut routed.tracks,
        held: false,
        guard: None,
    };
    gate.left(0, staged, Left::Dropped);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 0).unwrap();
    assert_eq!(outbound.sent_high(0), Some(64));
    assert_eq!(outbound.route_frontier(0, 0), Some(0));
    assert_eq!(outbound.route_frontier(0, 1), Some(64));
    assert_eq!(outbound.counters().submitted, 0);
    drop((first, second));
}

/// karyos#1659: a repair that every path refuses for good, as too large for
/// them, does not keep a younger one of its lane from leaving. It is asked
/// again after the others, and ends when the lane no longer retains it.
#[test]
fn a_refused_repair_gives_the_others_of_its_lane_their_turn() {
    use crate::repair::scheduler::RepairBudget;

    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, _seen_b) = path(2, 0);
    let mut halves = vec![a, b];
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let config = crate::agents::repair::RepairConfig {
        retransmit_window: Some(4 * 1056),
        ..Default::default()
    };
    outbound
        .enable_repair(&config, TERM.term_length, repair_identity())
        .unwrap();
    outbound.set_path_policy(super::super::PathPolicy::default());
    let mut now = 0;
    // One datagram for each message.
    let mut publish = |outbound: &mut Outbound, halves: &mut [_], length: usize| {
        let _ = log.publications[0]
            .append(&vec![0; length], AppendOptions::default())
            .unwrap();
        let _ = log.conductors[0].duty_cycle();
        now += 1;
        sent(&observer_a, 1);
        sent(&observer_b, 1);
        let _ = outbound.serve_routes(halves, BUDGET, None, now).unwrap();
        now
    };
    for length in [1000, 32, 32, 32] {
        let _ = publish(&mut outbound, &mut halves, length);
    }
    assert_eq!(outbound.submitted_high(0), Some(FRAME + 3 * 64));
    // From now on both paths take the small datagrams only.
    observer_a.set_send_limit(500);
    observer_b.set_send_limit(500);
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 10);
    for (id, start) in [(2, FRAME), (3, FRAME + 64)] {
        let mut nak = first_nak();
        nak.receiver.receiver_id = id;
        nak.range.start = start;
        nak.range.length = 64;
        let _ = outbound.nak_on(&nak, MEMBER, (0, true), 10);
    }
    let before = seen_a.lock().unwrap().len();
    sent(&observer_a, 2);
    sent(&observer_b, 2);
    let mut repair = |outbound: &mut Outbound, now| {
        outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), now)
    };
    assert_eq!(repair(&mut outbound, 20), 0, "the oldest is refused");
    assert_eq!(repair(&mut outbound, 30), 2, "the others go before it");
    for round in 0..100 {
        assert_eq!(repair(&mut outbound, 40 + round), 0);
    }
    let asked: Vec<usize> = seen_a.lock().unwrap()[before..]
        .iter()
        .map(Vec::len)
        .collect();
    assert_eq!(asked[1..3], [64, 64]);
    assert_eq!(asked.iter().filter(|len| **len > 500).count(), 102);
    let failed = |outbound: &Outbound| outbound.repair().unwrap().parts().1.counts().failed;
    assert_eq!(failed(&outbound), 0, "it is asked in each round");
    // The lane goes on until it no longer retains it.
    while outbound.readers()[0].floor() < FRAME {
        assert!(publish(&mut outbound, &mut halves, 32) < 1000);
    }
    let _ = outbound.serve_repair_routes(&mut halves, &mut RepairBudget::default(), 2000);
    assert_eq!(failed(&outbound), 1);
}

/// Guards `outbound` under `rate`; the guard's word.
fn guarded(
    outbound: &mut Outbound,
    rate: Option<karyos_sys::rate_limit::RatePolicy>,
) -> Arc<karyos_client::HeapWords> {
    use karyos_sys::sync::Ordering;

    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let spec = GuardSpec {
        lease: None,
        handoff_bound: 0,
        word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
        cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
        epoch: 2,
        empty_since: None,
        rate,
        reserve: None,
        policy: None,
        frontier: Default::default(),
    };
    outbound.guard(spec, 0).unwrap();
    word
}

/// Paths A and B, whose sockets take nothing yet, and a reliable
/// publication of one lane on both, which can repair.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn abandon_rig() -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    [ScriptedSocket; 2],
    [Seen; 2],
    SocketsRx<ScriptedSocket>,
) {
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, observer_b, seen_b, rx_b) = path_rx(2, 0);
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
    let config = crate::agents::repair::RepairConfig::default();
    outbound
        .enable_repair(&config, TERM.term_length, repair_identity())
        .unwrap();
    let observers = [observer_a, observer_b];
    (outbound, log, vec![a, b], observers, [seen_a, seen_b], rx_b)
}

/// karyos#1661: the last datagram of a lane, which the only path that held it
/// gave back as it left, is below the sent frontier: a repair can send it. It
/// counts as abandoned and not as sent.
#[test]
fn an_abandoned_tail_is_below_the_sent_frontier() {
    let (mut outbound, mut log, mut halves, [observer_a, _], [seen_a, seen_b], _rx) = abandon_rig();
    commit(&mut log, 0, 1);
    outbound.withhold_route(0, 1);
    outbound.leave_before_serve(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    assert!(seen_a.lock().unwrap().is_empty() && seen_b.lock().unwrap().is_empty());
    assert_eq!(outbound.submitted_high(0), Some(FRAME));
    assert_eq!(outbound.path_counters(1).unwrap().copies_abandoned, 1);
    assert_eq!(outbound.counters().submitted, 0);
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 2);
    sent(&observer_a, 1);
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(outbound.serve_repair_routes(&mut halves, &mut budget, 2), 1);
    assert_eq!(seen_a.lock().unwrap().len(), 1);
}

/// karyos#1661: the frontier never passes a datagram that a path still holds,
/// whether it is before the abandoned one or after it.
#[test]
fn an_abandoned_copy_does_not_carry_the_frontier_past_a_held_one() {
    for abandoned_first in [false, true] {
        let (mut outbound, mut log, mut halves, [observer_a, _], _seen, _rx) = abandon_rig();
        // A takes one of the two datagrams, B both.
        for index in 0..2 {
            if abandoned_first == (index == 0) {
                outbound.withhold_route(0, 1);
            }
            commit(&mut log, index, 1);
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
        }
        assert_eq!(outbound.routed_pending(0, 0), 1);
        assert_eq!(outbound.routed_pending(0, 1), 2);
        outbound.leave_before_serve(1);
        for now in 2..5 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
            let high = if abandoned_first { FRAME } else { 0 };
            assert_eq!(outbound.submitted_high(0), Some(high), "A holds its copy");
        }
        sent(&observer_a, 1);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 5).unwrap();
        assert_eq!(outbound.routed_pending(0, 0), 0);
        assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    }
}

/// karyos#1661: a copy that a slow path still holds of a datagram another path
/// sent does not keep the frontier below a later abandoned one.
#[test]
fn a_late_copy_does_not_hold_the_frontier_below_an_abandoned_one() {
    let (mut outbound, mut log, mut halves, [_, observer_b], _seen, _rx) = abandon_rig();
    sent(&observer_b, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(FRAME), "B sent it");
    outbound.withhold_route(0, 1);
    outbound.leave_before_serve(1);
    commit(&mut log, 1, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.routed_pending(0, 0), 1, "A holds its copy");
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
}

/// karyos#1661: a lane that reads again after a reset has abandoned nothing,
/// also when a path leaves before it took the datagram again.
#[test]
fn a_lane_that_reads_again_has_abandoned_nothing() {
    let (mut outbound, mut log, mut halves, [observer_a, _], [seen_a, _], rx_b) = abandon_rig();
    outbound.withhold_route(0, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    let _rx_b = reset(&mut halves, 1, rx_b);
    // No path has room for it yet.
    outbound.withhold_route(0, 1);
    outbound.withhold_route(1, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.readers()[0].position(), 0, "it reads again");
    assert_eq!(outbound.submitted_high(0), Some(0));
    outbound.leave_before_serve(1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(0));
    outbound.withhold_route(0, 0);
    sent(&observer_a, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 4).unwrap();
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    assert_eq!(outbound.submitted_high(0), Some(FRAME));
}

/// karyos#1661: a path leaves with all its lanes, so the stall of one lane
/// abandons the tail of a quiet one, whose frontier passes it too.
#[test]
fn the_tail_of_a_quiet_lane_is_abandoned_with_the_path() {
    let (a, observer_a, _seen_a) = path(1, 0);
    let (b, _observer_b, _seen_b) = path(2, 1_000);
    sent(&observer_a, 64);
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 2, false);
    outbound.set_path_policy(policy());
    for publication in &mut log.publications {
        let _ = publication
            .append(&[0; 1000], AppendOptions::default())
            .unwrap();
    }
    // Only B is there for the first datagram of each lane.
    let mut halves = vec![b];
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 10)
        .unwrap();
    halves.insert(0, a);
    commit(&mut log, 1, 2);
    let mut highs = Vec::new();
    for now in [20, 900_000, 1_000_100, 1_000_200] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        highs.push((outbound.submitted_high(0), outbound.submitted_high(1)));
    }
    assert_eq!(outbound.path_counters(1).unwrap().copies_abandoned, 2);
    assert_eq!(highs[1], (Some(0), Some(0)), "B holds them");
    assert_eq!(highs[3], (Some(3 * FRAME), Some(FRAME)));
}

/// karyos#1661: the reset of the only path that holds a reliable lane's tail
/// sends it again. While another path holds a copy the lane reads nothing
/// again, and a repair can send what only the reset path held.
#[test]
fn a_reset_leaves_no_tail_above_the_frontier() {
    for other_holds in [false, true] {
        let (mut outbound, mut log, mut halves, [observer_a, observer_b], [seen_a, _], rx_b) =
            abandon_rig();
        if other_holds {
            commit(&mut log, 0, 1);
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
        }
        outbound.withhold_route(0, 1);
        commit(&mut log, 1, 1);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
        assert_eq!(outbound.routed_pending(0, 0), usize::from(other_holds));
        let before = seen_a.lock().unwrap().len();
        let _rx_b = reset(&mut halves, 1, rx_b);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
        assert_eq!(outbound.submitted_high(0), Some(0), "nothing left yet");
        sent(&observer_a, 8);
        sent(&observer_b, 8);
        let tried = seen_a.lock().unwrap().len();
        for now in 4..8 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
        let end = if other_holds { 2 * FRAME } else { FRAME };
        assert_eq!(outbound.submitted_high(0), Some(end));
        let first: Vec<u8> = seen_a.lock().unwrap()[tried..]
            .iter()
            .map(|datagram| datagram[40])
            .collect();
        assert_eq!(first, [u8::from(!other_holds)], "{before} before");
        if other_holds {
            let mut nak = first_nak();
            nak.range.start = FRAME;
            let _ = outbound.nak_on(&nak, MEMBER, (0, true), 9);
            let mut budget = crate::repair::scheduler::RepairBudget::default();
            assert_eq!(outbound.serve_repair_routes(&mut halves, &mut budget, 9), 1);
            assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 1);
        }
    }
}

/// karyos#1661 with karyos#1635: the repair of an abandoned tail is its first
/// exposure, so it waits for the rate and pays it, once.
#[test]
fn the_repair_of_an_abandoned_tail_pays_the_rate() {
    let (mut outbound, mut log, mut halves, [observer_a, observer_b], [seen_a, _], _rx) =
        abandon_rig();
    let _word = guarded(&mut outbound, Some(message_rate(1)));
    sent(&observer_a, 8);
    sent(&observer_b, 8);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
    assert_eq!(tokens(&outbound), Some(0), "the first datagram took it");
    outbound.withhold_route(0, 1);
    outbound.leave_before_serve(1);
    commit(&mut log, 1, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    let guard = outbound.guard_gate().unwrap();
    assert_eq!(guard.unsent(0, FRAME, 2 * FRAME), Some((FRAME, 2 * FRAME)));
    let mut nak = first_nak();
    nak.range.start = FRAME;
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), 3);
    let mut repair = |outbound: &mut Outbound, now| {
        let mut budget = crate::repair::scheduler::RepairBudget::default();
        outbound.serve_repair_routes(&mut halves, &mut budget, now)
    };
    assert_eq!(repair(&mut outbound, 4), 0, "no token");
    assert_eq!(repair(&mut outbound, 2 * SECOND), 1);
    assert_eq!(tokens(&outbound), Some(0), "it paid");
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    // Asked for once more it is a repair like any other, and free.
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), 2 * SECOND + 500_000_000);
    assert_eq!(repair(&mut outbound, 2 * SECOND + 500_000_000), 1);
}

/// karyos#1661: what a path gives back on a lane that its guard aborts stays
/// above the frontier: nothing sends it any more.
#[test]
fn a_guards_abort_does_not_move_the_frontier() {
    for close_first in [false, true] {
        let (mut outbound, mut log, mut halves, _observers, _seen, _rx) = abandon_rig();
        let word = guarded(&mut outbound, None);
        outbound.withhold_route(0, 1);
        commit(&mut log, 0, 1);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
        assert_eq!(outbound.routed_pending(0, 1), 1);
        let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
        if close_first {
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
        }
        outbound.leave_before_serve(1);
        for now in 3..6 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
        assert_eq!(outbound.routed_pending(0, 1), 0);
        assert_eq!(outbound.submitted_high(0), Some(0), "first {close_first}");
    }
}

/// karyos#1661: a lane whose last datagram was abandoned drains to its seal
/// and sends its EOS, and the linger still repairs the datagram.
#[test]
fn an_abandoned_tail_does_not_hold_the_eos() {
    let (mut outbound, mut log, mut halves, [observer_a, _], [seen_a, _], _rx) = abandon_rig();
    outbound.withhold_route(0, 1);
    outbound.leave_before_serve(1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    log.publications.clear();
    log.conductors[0].seal().unwrap();
    let _ = log.conductors[0].duty_cycle().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    sent(&observer_a, 8);
    outbound.begin_removal(1, 1_000, 100);
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!((step.sent, step.gave_up), (1, false), "{step:?}");
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 20);
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    assert_eq!(
        outbound.serve_repair_routes(&mut halves, &mut budget, 20),
        1
    );
    let lengths: Vec<usize> = seen_a.lock().unwrap().iter().map(Vec::len).collect();
    assert_eq!(lengths, [32, 1032], "the EOS, then the repair");
}

/// The rig of [`abandon_rig`] with one datagram sent on both paths and a
/// second one that only B took and holds, exposed or not, under `rate`. Then
/// B's TX half goes away, as in a reset. Returns it too, and the datagrams A
/// sent.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn away_rig(
    exposed: bool,
    rate: Option<karyos_sys::rate_limit::RatePolicy>,
) -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    (EndpointId, Half<Scripted>),
    (Seen, SocketsRx<ScriptedSocket>),
    Arc<karyos_client::HeapWords>,
) {
    let (mut outbound, mut log, mut halves, [observer_a, observer_b], [seen_a, _], rx_b) =
        abandon_rig();
    let word = guarded(&mut outbound, rate);
    sent(&observer_a, 1);
    sent(&observer_b, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(FRAME));
    outbound.withhold_route(0, 1);
    commit(&mut log, 1, 1);
    let budget = if exposed {
        BUDGET
    } else {
        Budget { bytes: 0, work: 0 }
    };
    let _ = outbound.serve_routes(&mut halves, budget, None, 2).unwrap();
    assert_eq!(outbound.routed_pending(0, 1), 1, "only B holds it");
    let in_flight = outbound.guard_gate().unwrap().in_flight();
    assert_eq!(in_flight, Some(u64::from(exposed)));
    sent(&observer_a, 64);
    let away = halves.pop().unwrap();
    (outbound, log, halves, away, (seen_a, rx_b), word)
}

/// A NAK for the second datagram of [`away_rig`], and a round of repairs.
fn repair_second(
    outbound: &mut Outbound,
    halves: &mut [(EndpointId, Half<Scripted>)],
    now: u64,
) -> u32 {
    let mut nak = first_nak();
    nak.range.start = FRAME;
    let _ = outbound.nak_on(&nak, MEMBER, (0, true), now);
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    outbound.serve_repair_routes(halves, &mut budget, now)
}

/// The positions of the header-only frames in `seen` from `before` on.
fn beats(seen: &Seen, before: usize) -> Vec<u32> {
    seen.lock().unwrap()[before..]
        .iter()
        .filter(|datagram| datagram.len() == 32)
        .map(|datagram| u32::from_le_bytes(datagram[8..12].try_into().unwrap()))
        .collect()
}

/// karyos#1663: a heartbeat never passes the sent frontier, whatever the
/// reader read: above it a NAK is refused. The frontier passes what a path
/// that is away held as soon as another path can send, so the heartbeat
/// announces it and a repair sends it.
#[test]
fn a_heartbeat_announces_what_an_away_path_held_once_it_can_be_repaired() {
    let (mut outbound, _log, mut halves, away, (seen_a, _rx), _word) = away_rig(false, None);
    let frame = u32::try_from(FRAME).unwrap();
    assert_eq!(outbound.readers()[0].position(), 2 * FRAME);
    let before = seen_a.lock().unwrap().len();
    for now in [100, 200] {
        let _ = outbound.serve_routed_heartbeats(&mut halves, now, 100);
    }
    assert_eq!(beats(&seen_a, before), [frame], "the frontier did not move");
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 300)
        .unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    let _ = outbound.serve_routed_heartbeats(&mut halves, 300, 100);
    assert_eq!(beats(&seen_a, before), [frame, 2 * frame]);
    assert_eq!(outbound.path_counters(1).unwrap().copies_abandoned, 1);
    assert_eq!(repair_second(&mut outbound, &mut halves, 301), 1);
    assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 1);
    halves.push(away);
}

/// karyos#1663: with every path away nobody could announce or repair, so the
/// frontier stays, nothing more is read and the removal sends no EOS. The
/// first path that is back in a new epoch goes on from there.
#[test]
fn with_every_path_away_the_frontier_stays() {
    let (mut outbound, mut log, mut halves, away, (seen_a, _), _word) = away_rig(true, None);
    let a = halves.pop().unwrap();
    commit(&mut log, 2, 1);
    for now in 3..6 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        assert_eq!(outbound.submitted_high(0), Some(FRAME));
        assert_eq!(outbound.readers()[0].position(), 2 * FRAME);
    }
    log.publications.clear();
    log.conductors[0].seal().unwrap();
    let _ = log.conductors[0].duty_cycle().unwrap();
    outbound.begin_removal(1, 1_000, 100);
    let step = outbound.serve_removal_routes(&mut halves, 10);
    assert_eq!((step.sent, step.drained), (0, false), "{step:?}");
    // A is there again: what only B held is repaired, the third is sent.
    halves.push(a);
    for now in 11..14 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.submitted_high(0), Some(3 * FRAME));
    assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 2);
    let step = outbound.serve_removal_routes(&mut halves, 14);
    assert_eq!((step.sent, step.gave_up), (1, false), "{step:?}");
    assert_eq!(repair_second(&mut outbound, &mut halves, 15), 1);
    halves.push(away);
}

/// karyos#1663: a path that is there but out of the live set can neither
/// announce nor repair, so the frontier waits until it is back.
#[test]
fn a_path_that_left_does_not_take_over_what_an_away_path_held() {
    let (mut outbound, _log, mut halves, away, _seen, _word) = away_rig(false, None);
    let backoff = 1_000;
    outbound.set_path_backoff(backoff);
    // A leaves while B is still there, with a full socket.
    halves.push(away);
    outbound.leave_before_serve(0);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    let away = halves.pop().unwrap();
    for now in [4, 5, 6 + backoff] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    assert_eq!(outbound.route_state(0), Some((false, true)), "A returns");
    assert_eq!(outbound.submitted_high(0), Some(FRAME));
    let _ = outbound
        .serve_routes(&mut halves, BUDGET, None, 7 + backoff)
        .unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    halves.push(away);
}

/// karyos#1663: the EOS of a removed lane does not wait for a path that is
/// away, in the live set or not, and the linger repairs what it held.
#[test]
fn what_an_away_path_held_does_not_hold_the_eos() {
    for left in [false, true] {
        let (mut outbound, mut log, mut halves, away, (seen_a, _rx), _word) = away_rig(false, None);
        if left {
            outbound.leave_before_serve(1);
        }
        log.publications.clear();
        log.conductors[0].seal().unwrap();
        let _ = log.conductors[0].duty_cycle().unwrap();
        outbound.begin_removal(1, 1_000, 100);
        let step = outbound.serve_removal_routes(&mut halves, 3);
        assert_eq!(step.sent, 0, "not above the frontier: {step:?}");
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 4).unwrap();
        let before = seen_a.lock().unwrap().len();
        let step = outbound.serve_removal_routes(&mut halves, 5);
        assert_eq!((step.sent, step.gave_up), (1, false), "{step:?}");
        let end = u32::try_from(2 * FRAME).unwrap();
        assert_eq!(beats(&seen_a, before), [end], "left {left}");
        assert_eq!(repair_second(&mut outbound, &mut halves, 6), 1);
        assert_eq!(outbound.path_counters(1).unwrap().copies_abandoned, 1);
        halves.push(away);
    }
}

/// karyos#1663 and karyos#1758: the half of a path that holds a copy is gone, and the
/// path never opens again. The copy is given up at once, with another path or
/// without one. If it was exposed the close of the guard waits until the endpoint
/// proves that the epoch is over, by a reset or by its end. An absent half proves
/// nothing. The frontier stays where it is on an aborted lane.
#[test]
fn a_close_waits_for_the_proof_of_an_endpoint_that_failed_and_not_for_its_reopen() {
    for (exposed, unknown) in [(false, false), (true, false), (false, true)] {
        for other in [true, false] {
            let (mut outbound, _log, mut halves, mut away, (_, _rx), word) = if unknown {
                unknown_rig()
            } else {
                away_rig(exposed, None)
            };
            let case = format!("exposed {exposed}, unknown {unknown}, other {other}");
            let ended = ended_b(&mut outbound);
            let a = (!other).then(|| halves.pop().unwrap());
            let high = outbound.submitted_high(0);
            let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
            for now in 10..13 {
                let _ = outbound
                    .serve_routes(&mut halves, BUDGET, None, now)
                    .unwrap();
            }
            let in_flight = |outbound: &Outbound| outbound.guard_gate().unwrap().in_flight();
            let left = u64::from(exposed || unknown);
            assert_eq!(in_flight(&outbound), Some(left), "{case}");
            assert_eq!(outbound.routed_pending(0, 1), 0, "{case}");
            if other {
                ended.reset(BackendEpoch::FIRST);
            } else {
                ended.gone();
            }
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, 13)
                .unwrap();
            assert_eq!(in_flight(&outbound), Some(0), "{case}");
            assert_eq!(outbound.submitted_high(0), high, "{case}");
            halves.extend(a);
            away.0 = EndpointId(9);
            halves.push(away);
        }
    }
}

/// karyos#1663: a guard closes while a path is away. What that path was handed
/// and has no result for may have been sent, so its outcome is not `Aborted`:
/// the lane ends with it as unknown. What was never exposed never leaves. With
/// another path it was given up before the close, so it is unknown too.
#[test]
fn a_close_keeps_what_an_away_path_may_have_sent_unknown() {
    use karyos_sys::frame::Lane;
    use karyos_sys::submission_frontier::{Final, SubmissionFrontier};

    for exposed in [false, true] {
        for other in [true, false] {
            let (mut outbound, _log, mut halves, away, _seen, word) = away_rig(exposed, None);
            let outcomes = Arc::new(SubmissionFrontier::new());
            let guard = outbound.guard_gate_mut().unwrap();
            guard.set_frontier(Arc::clone(&outcomes));
            let a = (!other).then(|| halves.pop().unwrap());
            let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
            for now in 3..6 {
                let _ = outbound
                    .serve_routes(&mut halves, BUDGET, None, now)
                    .unwrap();
            }
            let case = format!("exposed {exposed}, other {other}");
            let (state, at) = outcomes.read(Lane::ZERO);
            assert!(matches!(state, Final::Finished { .. }), "{case}");
            // Only a message that ends above `sent_hi` is `Aborted`.
            let unknown = exposed || other;
            assert_eq!(at.sent_hi >= 2 * FRAME, unknown, "{case}: {at:?}");
            assert_eq!(at.unknown_hi >= 2 * FRAME, unknown, "{case}: {at:?}");
            halves.extend(a);
            halves.push(away);
        }
    }
}

/// [`away_rig`], where B's send of the second datagram proved nothing.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn unknown_rig() -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    (EndpointId, Half<Scripted>),
    (Seen, SocketsRx<ScriptedSocket>),
    Arc<karyos_client::HeapWords>,
) {
    let (mut outbound, mut log, mut halves, [observer_a, observer_b], [seen_a, _], rx_b) =
        abandon_rig();
    let word = guarded(&mut outbound, Some(message_rate(20)));
    sent(&observer_a, 1);
    sent(&observer_b, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    outbound.withhold_route(0, 1);
    observer_b.push_send(SendResult::Sent {
        sent: 0,
        error: None,
    });
    commit(&mut log, 1, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.guard_gate().unwrap().in_flight(), Some(1));
    assert_eq!(outbound.routed_pending(0, 1), 0, "it left the queue");
    sent(&observer_a, 64);
    let away = halves.pop().unwrap();
    (outbound, log, halves, away, (seen_a, rx_b), word)
}

/// karyos#1663 with karyos#1635: what an away path held pays the rate once.
/// Never exposed, its repair pays. Exposed without a result or of unknown
/// exposure, it may have left: its charge stays, and the repair takes no
/// tokens.
#[test]
fn what_an_away_path_held_pays_the_rate_once() {
    for (exposed, unknown) in [(false, false), (true, false), (false, true)] {
        let (mut outbound, _log, mut halves, away, (seen_a, _rx), _word) = if unknown {
            unknown_rig()
        } else {
            away_rig(exposed, Some(message_rate(20)))
        };
        let paid =
            |outbound: &Outbound| 20 - outbound.guard_gate().unwrap().message_tokens().unwrap();
        let first = 1 + u64::from(exposed || unknown);
        assert_eq!(paid(&outbound), first);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
        assert_eq!(
            paid(&outbound),
            first,
            "exposed {exposed}, unknown {unknown}"
        );
        let in_flight = outbound.guard_gate().unwrap().in_flight();
        assert_eq!(in_flight, Some(u64::from(exposed || unknown)));
        assert_eq!(repair_second(&mut outbound, &mut halves, 4), 1);
        assert_eq!(paid(&outbound), 2, "exposed {exposed}, unknown {unknown}");
        assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 1);
        halves.push(away);
    }
}

/// karyos#1663 and karyos#1664: a copy that the socket refused was exposed and
/// never left, and one of unknown exposure may not have left. Its path goes
/// away and the lease expires after the round of repairs began: a repair of it
/// would be its first exposure, so it is checked at that moment and does not
/// go, as for one that was never exposed.
#[test]
fn a_repair_of_what_an_away_path_held_needs_the_lease() {
    use karyos_sys::guard_lease::{LeaseCell, LeaseState};

    for (exposed, unknown) in [(false, false), (true, false), (false, true)] {
        for (cutoff, repairs) in [(1_000, 1), (10, 0)] {
            let (mut outbound, _log, mut halves, away, (seen_a, _rx), _word) = if unknown {
                unknown_rig()
            } else {
                away_rig(exposed, None)
            };
            let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
            assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
            let lease = Arc::new(LeaseCell::new());
            lease.write(&karyos_sys::sync::AtomicU64::new(0), |_, state| {
                let (cutoff, latched) = (Some(cutoff), false);
                (
                    LeaseState {
                        cutoff,
                        latched,
                        ..state
                    },
                    (),
                )
            });
            let gate = outbound.guard_gate_mut().unwrap();
            gate.set_lease(Some(lease), 50);
            gate.set_lease_clock(|| 100);
            let before = seen_a.lock().unwrap().len();
            let case = format!("exposed {exposed}, unknown {unknown}, cutoff {cutoff}");
            let served = repair_second(&mut outbound, &mut halves, 9);
            assert_eq!(served, repairs, "{case}");
            let sent = seen_a.lock().unwrap().len() - before;
            assert_eq!(sent, usize::try_from(repairs).unwrap(), "{case}");
            halves.push(away);
        }
    }
}

/// karyos#1663: the outcome of a message that only a path with a failed
/// endpoint held is decided, so the outcomes and the retention of a guarded
/// lane go on. It may be repaired, so it is a hole and not submitted.
#[test]
fn what_an_away_path_held_does_not_hold_the_outcomes() {
    use karyos_sys::frame::Lane;
    use karyos_sys::submission_frontier::SubmissionFrontier;

    let (mut outbound, mut log, mut halves, away, _seen, _word) = away_rig(true, None);
    let outcomes = Arc::new(SubmissionFrontier::new());
    let guard = outbound.guard_gate_mut().unwrap();
    guard.set_frontier(Arc::clone(&outcomes));
    commit(&mut log, 2, 1);
    for now in 3..5 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
    }
    let at = outcomes.read(Lane::ZERO).1;
    assert_eq!((at.resolved, at.unknown_hi), (3 * FRAME, 2 * FRAME));
    halves.push(away);
}

/// karyos#1663: every lane of the path that is away, also one that never sent
/// anything, and wherever the lanes begin. One that has nothing to send stays
/// where it begins, and its heartbeats say so.
#[test]
fn every_lane_of_an_away_path_goes_on() {
    for before in [0, 2] {
        lanes_of_an_away_path(before);
    }
}

fn lanes_of_an_away_path(before: u8) {
    let start = u64::from(before) * FRAME;
    let (a, observer_a, seen_a) = path(1, 0);
    let (b, _observer_b, _seen_b) = path(2, 0);
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed_joined(&routes, ALIAS, TERM, (3, before), true);
    let mut halves = vec![a, b];
    outbound.withhold_route(0, 2);
    for publication in &mut log.publications[..2] {
        let _ = publication
            .append(&[7; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    let highs = |outbound: &Outbound| [0, 1, 2].map(|lane| outbound.submitted_high(lane).unwrap());
    assert_eq!(highs(&outbound), [start; 3]);
    assert_eq!([0, 1].map(|lane| outbound.routed_pending(lane, 1)), [1; 2]);
    sent(&observer_a, 8);
    let away = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    let end = start + FRAME;
    assert_eq!(highs(&outbound), [end, end, start]);
    for now in [100, 200] {
        let _ = outbound.serve_routed_heartbeats(&mut halves, now, 100);
    }
    let positions = [end, end, start].map(|at| u32::try_from(at).unwrap());
    assert_eq!(beats(&seen_a, 0), positions);
    halves.push(away);
}

/// karyos#1663: B holds the second datagram alone and is away, and the
/// frontier passed it. Then B is open again before any repair: the lane reads
/// it again and B holds it once more, with no room to send it. Or A goes away
/// too. The frontier never goes back, so a NAK for it is not refused.
#[test]
fn the_frontier_never_goes_back_behind_what_it_passed() {
    for rate in [None, Some(message_rate(1))] {
        frontier_stays_above(rate);
    }
}

fn frontier_stays_above(rate: Option<karyos_sys::rate_limit::RatePolicy>) {
    let (mut outbound, _log, mut halves, away, (seen_a, rx_b), _word) = away_rig(false, rate);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    let a = halves.pop().unwrap();
    for now in 4..6 {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        assert_eq!(outbound.submitted_high(0), Some(2 * FRAME), "both away");
    }
    halves.extend([a, away]);
    let _rx_b = reset(&mut halves, 1, rx_b);
    // A skips both again, and B's socket has no room.
    outbound.withhold_route(0, 2);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 7).unwrap();
    assert_eq!(outbound.routed_pending(0, 1), 2, "B holds them again");
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    // Under the rate the repair waits for its token.
    if rate.is_some() {
        assert_eq!(repair_second(&mut outbound, &mut halves, 8), 0);
    }
    let later = 2 * SECOND;
    assert_eq!(repair_second(&mut outbound, &mut halves, later), 1);
    assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 1);
}

/// karyos#1663: A goes away first and B, which holds the second datagram, after
/// it. As soon as A is open again the frontier passes the datagram, with no
/// new data and with B still away.
#[test]
fn a_path_that_is_back_takes_over_what_an_away_path_held() {
    let (mut outbound, _log, mut halves, away, _seen, _word) = away_rig(false, None);
    let a = halves.pop().unwrap();
    halves.push(away);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    let away = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 4).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(FRAME));
    halves.push(a);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 5).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    assert_eq!(repair_second(&mut outbound, &mut halves, 6), 1);
    halves.push(away);
}

/// karyos#1663: B goes away, the frontier passes what it held, and A goes away
/// before it repaired that. With no path back the removal of the lane is not a
/// clean end: it sends no EOS and says so at its bound. With A back before, the
/// EOS and the repair go.
#[test]
fn a_removal_with_every_path_away_is_not_a_clean_end() {
    for back in [false, true] {
        let (mut outbound, mut log, mut halves, away, (seen_a, _rx), _word) = away_rig(false, None);
        log.publications.clear();
        log.conductors[0].seal().unwrap();
        let _ = log.conductors[0].duty_cycle().unwrap();
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
        assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
        let a = halves.pop().unwrap();
        outbound.begin_removal(1, 1_000, 100);
        for now in [10, 500] {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
            let step = outbound.serve_removal_routes(&mut halves, now);
            assert_eq!((step.sent, step.drained), (0, false), "{step:?}");
        }
        halves.push(a);
        if back {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, 600)
                .unwrap();
            let step = outbound.serve_removal_routes(&mut halves, 600);
            assert_eq!((step.sent, step.unsent), (1, false), "{step:?}");
            assert_eq!(repair_second(&mut outbound, &mut halves, 601), 1);
            assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 1);
        } else {
            let a = halves.pop().unwrap();
            let step = outbound.serve_removal_routes(&mut halves, 1_011);
            assert_eq!((step.sent, step.unsent), (0, true), "{step:?}");
            assert!(step.drained, "it ends all the same");
            halves.push(a);
        }
        halves.push(away);
    }
}

/// karyos#1663: the last token paid for a copy that was exposed without a
/// result on a path whose endpoint failed for good. It is spent once: the
/// repair takes none, and the bucket fills again with time.
#[test]
fn an_exposed_copy_of_an_away_path_takes_no_capacity_for_good() {
    let (mut outbound, mut log, mut halves, [observer_a, _], [seen_a, _], _rx) = abandon_rig();
    let _word = guarded(&mut outbound, Some(message_rate(1)));
    let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
    outbound.withhold_route(0, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    assert_eq!(outbound.guard_gate().unwrap().in_flight(), Some(1));
    assert_eq!(tokens(&outbound), Some(0));
    sent(&observer_a, 64);
    let away = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.guard_gate().unwrap().in_flight(), Some(1));
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 3);
    let mut budget = crate::repair::scheduler::RepairBudget::default();
    let repaired = outbound.serve_repair_routes(&mut halves, &mut budget, 3);
    assert_eq!((repaired, tokens(&outbound)), (1, Some(0)), "with no token");
    // Each second pays for one first send.
    commit(&mut log, 1, 3);
    for second in 1..4 {
        let now = second * SECOND + 4;
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        let sends = 1 + usize::try_from(second).unwrap();
        assert_eq!(seen_a.lock().unwrap().len(), sends);
        assert_eq!(tokens(&outbound), Some(0));
    }
    halves.push(away);
}

/// karyos#1663: B is open again long after, when the retention gave back what
/// it held: the lane reads nothing below its floor, consumed or not.
#[test]
fn a_late_reopen_reads_nothing_below_the_floor() {
    for consumed in [false, true] {
        let (mut outbound, mut log, mut halves, [observer_a, observer_b], [_, seen_b], rx_b) = {
            let (a, observer_a, seen_a) = path(1, 0);
            let (b, observer_b, seen_b, rx_b) = path_rx(2, 0);
            let routes = [
                (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
                (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
            ];
            let (mut outbound, log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
            let config = crate::agents::repair::RepairConfig {
                retransmit_window: Some(4 * 1056),
                ..crate::agents::repair::RepairConfig::default()
            };
            outbound
                .enable_repair(&config, TERM.term_length, repair_identity())
                .unwrap();
            let observers = [observer_a, observer_b];
            (outbound, log, vec![a, b], observers, [seen_a, seen_b], rx_b)
        };
        let _word = guarded(&mut outbound, None);
        outbound.withhold_route(0, 1);
        commit(&mut log, 0, 1);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
        assert_eq!(outbound.routed_pending(0, 1), 1);
        sent(&observer_a, 64);
        let away = halves.pop().unwrap();
        let mut now = 2;
        for index in 1..13 {
            commit(&mut log, index, 1);
            let positions = [outbound.submitted_high(0).unwrap()];
            let consumption = consumed.then_some(&positions[..]);
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, consumption, now)
                .unwrap();
            let _ = log.conductors[0].duty_cycle().unwrap();
            now += 1;
        }
        seen_b.lock().unwrap().clear();
        let floor = outbound.readers()[0].floor();
        assert!(floor > FRAME, "the first is given back: {floor}");
        halves.push(away);
        let _rx_b = reset(&mut halves, 1, rx_b);
        sent(&observer_b, 64);
        for _ in 0..6 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
            now += 1;
        }
        let first = seen_b.lock().unwrap().iter().map(|sent| sent[40]).min();
        assert!(first.is_none_or(|first| u64::from(first) * FRAME >= floor));
        assert_eq!(outbound.counters().read_errors, 0);
        assert_eq!(outbound.guard_gate().unwrap().in_flight(), Some(0));
        assert_eq!(outbound.submitted_high(0), Some(13 * FRAME));
    }
}

/// karyos#1663: B is open again while its publication lingers, after the EOS
/// went. What is read again goes out, the EOS is repeated, and nothing stays in
/// flight at the end.
#[test]
fn a_late_reopen_during_the_linger_leaves_nothing_in_flight() {
    let (mut outbound, mut log, mut halves, away, (seen_a, rx_b), _word) = away_rig(true, None);
    log.publications.clear();
    log.conductors[0].seal().unwrap();
    let _ = log.conductors[0].duty_cycle().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    outbound.begin_removal(1, 1_000, 100);
    assert_eq!(outbound.serve_removal_routes(&mut halves, 4).sent, 1);
    halves.push(away);
    let _rx_b = reset(&mut halves, 1, rx_b);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 5).unwrap();
    assert!(outbound.routed_pending(0, 1) > 0, "read again");
    // B's socket has no room; it is away again and the linger ends.
    let away = halves.pop().unwrap();
    let before = seen_a.lock().unwrap().len();
    for now in [6, 200, 1_100] {
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, now)
            .unwrap();
        let _ = outbound.serve_removal_routes(&mut halves, now);
    }
    assert!(!beats(&seen_a, before).is_empty(), "the EOS is repeated");
    // Of the second epoch: the end of the first one says nothing of it.
    let ended = ended_b(&mut outbound);
    let second = BackendEpoch::FIRST.next().unwrap();
    for (epoch, left) in [(BackendEpoch::FIRST, 1), (second, 0)] {
        ended.reset(epoch);
        let _ = outbound
            .serve_routes(&mut halves, BUDGET, None, 1_100)
            .unwrap();
        let in_flight = outbound.guard_gate().unwrap().in_flight();
        assert_eq!(in_flight, Some(left), "{epoch:?}");
    }
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    assert!(outbound.serve_removal_routes(&mut halves, 1_101).drained);
    halves.push(away);
}

/// karyos#1663: on a lane that its guard aborted the frontier stays, whatever
/// path goes or comes back, and nothing is sent.
#[test]
fn after_an_abort_no_path_moves_the_frontier() {
    let (mut outbound, _log, mut halves, away, (seen_a, rx_b), word) = away_rig(false, None);
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let before = seen_a.lock().unwrap().len();
    let mut now = 3;
    let mut check = |outbound: &mut Outbound, halves: &mut Vec<_>| {
        for _ in 0..3 {
            let _ = outbound.serve_routes(halves, BUDGET, None, now).unwrap();
            now += 1;
            assert_eq!(outbound.submitted_high(0), Some(FRAME));
            assert_eq!(outbound.guard_gate().unwrap().in_flight(), Some(0));
        }
    };
    check(&mut outbound, &mut halves);
    halves.push(away);
    let _rx_b = reset(&mut halves, 1, rx_b);
    check(&mut outbound, &mut halves);
    let a = halves.remove(0);
    check(&mut outbound, &mut halves);
    let b = halves.pop().unwrap();
    check(&mut outbound, &mut halves);
    halves.push(a);
    check(&mut outbound, &mut halves);
    assert_eq!(seen_a.lock().unwrap().len(), before);
    halves.push(b);
}

/// karyos#1663: A's endpoint failed for good, and B stages the second datagram
/// alone. B's endpoint is reset, and B comes back in a new epoch, still alone.
/// The reopen settles the old copy, whether it was exposed or not, and the lane
/// reads the datagram again: it is sent, and the frontier and the heartbeat
/// pass it.
#[test]
fn a_path_that_is_back_alone_sends_again_what_it_held() {
    for exposed in [false, true] {
        let (mut outbound, mut log, mut halves, [observer_a, observer_b], [_, seen_b], rx_b) =
            abandon_rig();
        let _word = guarded(&mut outbound, None);
        sent(&observer_a, 1);
        sent(&observer_b, 1);
        commit(&mut log, 0, 1);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
        let failed = halves.remove(0);
        let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
        commit(&mut log, 1, 1);
        let budget = if exposed {
            BUDGET
        } else {
            Budget { bytes: 0, work: 0 }
        };
        let _ = outbound.serve_routes(&mut halves, budget, None, 3).unwrap();
        assert_eq!(outbound.routed_pending(0, 1), 1);
        let in_flight = |outbound: &Outbound| outbound.guard_gate().unwrap().in_flight();
        assert_eq!(in_flight(&outbound), Some(u64::from(exposed)));
        let back = halves.pop().unwrap();
        for now in 4..6 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
            assert_eq!(outbound.submitted_high(0), Some(FRAME), "nobody can send");
        }
        halves.push(back);
        let _rx_b = reset(&mut halves, 0, rx_b);
        seen_b.lock().unwrap().clear();
        let nothing = Budget { bytes: 0, work: 0 };
        let _ = outbound
            .serve_routes(&mut halves, nothing, None, 6)
            .unwrap();
        assert_eq!(in_flight(&outbound), Some(0), "the old copy is settled");
        sent(&observer_b, 64);
        // The first datagram goes again as catch-up, the second after it.
        for now in 7..9 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
        let again: Vec<u8> = seen_b.lock().unwrap().iter().map(|sent| sent[40]).collect();
        assert_eq!(again, [0, 1], "exposed {exposed}");
        assert_eq!(outbound.routed_pending(0, 1), 0, "exposed {exposed}");
        assert_eq!(in_flight(&outbound), Some(0));
        assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
        for now in [100, 200] {
            let _ = outbound.serve_routed_heartbeats(&mut halves, now, 100);
        }
        let end = u32::try_from(2 * FRAME).unwrap();
        assert_eq!(beats(&seen_b, 0).last(), Some(&end));
        halves.push(failed);
    }
}

/// karyos#1663: A and B each hold one datagram, either first, or both hold the
/// same one. Both go away, and only A comes back, in a new epoch. B's copy keeps
/// the lane from reading again, and then B's copy is given up too, so the
/// frontier passes all of them. On a reliable lane repairs send each once; an
/// unreliable one loses them and goes on with the next.
#[test]
fn a_path_that_is_back_alone_leaves_nothing_below_the_frontier() {
    for reliable in [true, false] {
        for exposed in [false, true] {
            for held in [&[0, 1][..], &[1, 0], &[2]] {
                split_between_away_paths(reliable, exposed, held);
            }
        }
    }
}

/// `held`: per datagram the route that holds it, or 2 for both.
fn split_between_away_paths(reliable: bool, exposed: bool, held: &[usize]) {
    let case = format!("reliable {reliable}, exposed {exposed}, held {held:?}");
    let count = u8::try_from(held.len()).unwrap();
    let end = u64::from(count) * FRAME;
    let (a, observer_a, seen_a, rx_a) = path_rx(1, 0);
    let (b, _observer_b, _seen_b) = path(2, 0);
    let routes = [
        (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
        (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
    ];
    let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, reliable);
    if reliable {
        let config = crate::agents::repair::RepairConfig::default();
        outbound
            .enable_repair(&config, TERM.term_length, repair_identity())
            .unwrap();
    }
    let _word = guarded(&mut outbound, None);
    let mut halves = vec![a, b];
    let budget = if exposed {
        BUDGET
    } else {
        Budget { bytes: 0, work: 0 }
    };
    for (index, route) in (0..count).zip(held) {
        if *route < 2 {
            outbound.withhold_route(1 - route, 1);
        }
        commit(&mut log, index, 1);
        let _ = outbound.serve_routes(&mut halves, budget, None, 1).unwrap();
    }
    assert_eq!(
        [0, 1].map(|route| outbound.routed_pending(0, route)),
        [1; 2]
    );
    let b = halves.pop().unwrap();
    let a = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(0), "{case}");
    halves.push(a);
    let _rx_a = reset(&mut halves, 0, rx_a);
    seen_a.lock().unwrap().clear();
    sent(&observer_a, 64);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    assert!(seen_a.lock().unwrap().is_empty(), "{case}: not read again");
    assert_eq!(
        [0, 1].map(|route| outbound.routed_pending(0, route)),
        [0; 2]
    );
    // Only the first datagram was exposed. What A had is over with its reset. B's
    // half is only away.
    let left = u64::from(exposed && held[0] > 0);
    let in_flight = outbound.guard_gate().unwrap().in_flight();
    assert_eq!(in_flight, Some(left), "{case}");
    assert_eq!(outbound.submitted_high(0), Some(end), "{case}");
    if reliable {
        for index in 0..u64::from(count) {
            let mut nak = first_nak();
            nak.range.start = index * FRAME;
            let _ = outbound.nak_on(&nak, MEMBER, (0, true), 4);
        }
        let mut repairs = crate::repair::scheduler::RepairBudget::default();
        let _ = outbound.serve_repair_routes(&mut halves, &mut repairs, 4);
    }
    commit(&mut log, count, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 5).unwrap();
    let arrived: Vec<u8> = seen_a.lock().unwrap().iter().map(|sent| sent[40]).collect();
    let first = if reliable { 0 } else { count };
    assert_eq!(arrived, (first..=count).collect::<Vec<u8>>(), "{case}");
    assert_eq!(outbound.submitted_high(0), Some(end + FRAME), "{case}");
    halves.push(b);
}

/// karyos#1664: each datagram pays the rate once, whatever happens between
/// its exposure and its result. B holds the second datagram alone, never
/// exposed, exposed or of unknown exposure, and its endpoint is reset, at once or after a cycle in which it was
/// away, with a repair on A in between or without. Then the lane reads both
/// datagrams again.
#[test]
fn a_datagram_that_may_have_left_pays_once_over_a_reset() {
    for (exposed, unknown) in [(false, false), (true, false), (false, true)] {
        for (away_first, repaired) in [(false, false), (true, false), (true, true)] {
            let burst = 20;
            let (mut outbound, _log, mut halves, away, (_seen_a, rx_b), _word) = if unknown {
                unknown_rig()
            } else {
                away_rig(exposed, Some(message_rate(burst)))
            };
            let first = 1 + u64::from(exposed || unknown);
            let case = format!(
                "exposed {exposed}, unknown {unknown}, away {away_first}, repaired {repaired}"
            );
            let spent = |outbound: &Outbound| {
                burst - outbound.guard_gate().unwrap().message_tokens().unwrap()
            };
            assert_eq!(spent(&outbound), first, "{case}");
            if away_first {
                let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
                assert_eq!(spent(&outbound), first, "{case}");
            }
            if repaired {
                assert_eq!(repair_second(&mut outbound, &mut halves, 4), 1, "{case}");
                assert_eq!(spent(&outbound), 2, "{case}");
            }
            halves.push(away);
            let _rx_b = reset(&mut halves, 1, rx_b);
            for now in 5..8 {
                let _ = outbound
                    .serve_routes(&mut halves, BUDGET, None, now)
                    .unwrap();
            }
            assert_eq!(outbound.readers()[0].position(), 2 * FRAME, "{case}");
            assert_eq!(outbound.submitted_high(0), Some(2 * FRAME), "{case}");
            assert_eq!(spent(&outbound), 2, "{case}");
        }
    }
}

/// karyos#1664: what a lane reads again after a reset takes no tokens if it was
/// paid for, and this bounds it: the lane reads from what every receiver
/// consumed, and at most the retransmit window back, or as far as a required
/// receiver lags within its own window. A second reset sends no more than that, and a new datagram waits for its token all the same.
#[test]
fn a_reset_sends_at_most_the_window_again_without_tokens() {
    for (consumed, first) in [(0, 8), (10, 10)] {
        let (a, observer_a, seen_a) = path(1, 0);
        let (b, observer_b, _seen_b, rx_b) = path_rx(2, 0);
        let routes = [
            (EndpointId(1), SocketAddr::from(([127, 0, 0, 1], 41_000))),
            (EndpointId(2), SocketAddr::from(([127, 0, 0, 2], 41_000))),
        ];
        let (mut outbound, mut log) = outbound_routed(&routes, ALIAS, TERM, 1, true);
        let config = crate::agents::repair::RepairConfig {
            retransmit_window: Some(4 * 1056),
            ..crate::agents::repair::RepairConfig::default()
        };
        outbound
            .enable_repair(&config, TERM.term_length, repair_identity())
            .unwrap();
        let _word = guarded(&mut outbound, Some(message_rate(1)));
        sent(&observer_a, 64);
        sent(&observer_b, 64);
        let mut halves = vec![a, b];
        let consumption = [consumed * FRAME];
        for index in 0..12 {
            commit(&mut log, index, 1);
            let now = u64::from(index) * SECOND + 1;
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, Some(&consumption), now)
                .unwrap();
            let _ = log.conductors[0].duty_cycle().unwrap();
        }
        assert_eq!(seen_a.lock().unwrap().len(), 12, "one each second");
        let now = 11 * SECOND + 2;
        let mut rx = rx_b;
        for _ in 0..2 {
            seen_a.lock().unwrap().clear();
            rx = reset(&mut halves, 1, rx);
            for _ in 0..8 {
                let _ = outbound
                    .serve_routes(&mut halves, BUDGET, Some(&consumption), now)
                    .unwrap();
            }
            let again: Vec<u8> = seen_a.lock().unwrap().iter().map(|sent| sent[40]).collect();
            assert_eq!(
                again,
                (first..12).collect::<Vec<u8>>(),
                "consumed {consumed}"
            );
            assert_eq!(outbound.guard_gate().unwrap().message_tokens(), Some(0));
        }
        // A new one waits for its token.
        commit(&mut log, 12, 1);
        for (now, last) in [(now, 11), (now + SECOND, 12)] {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, Some(&consumption), now)
                .unwrap();
            assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], last);
        }
    }
}

/// karyos#1664: a repair of what was paid for before took no tokens, so one
/// that the kernel refuses gives none back.
#[test]
fn a_refused_repair_of_what_was_paid_for_gives_no_tokens_back() {
    let (mut outbound, mut log, mut halves, [observer_a, _], [seen_a, _], _rx) = abandon_rig();
    let _word = guarded(&mut outbound, Some(message_rate(20)));
    let tokens = |outbound: &Outbound| outbound.guard_gate().unwrap().message_tokens();
    outbound.withhold_route(0, 1);
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    let away = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 2).unwrap();
    assert_eq!(tokens(&outbound), Some(19));
    let _ = outbound.nak_on(&first_nak(), MEMBER, (0, true), 3);
    for (sends, repairs) in [(0, 0), (1, 1)] {
        sent(&observer_a, sends);
        let mut budget = crate::repair::scheduler::RepairBudget::default();
        let served = outbound.serve_repair_routes(&mut halves, &mut budget, 3);
        assert_eq!((served, tokens(&outbound)), (repairs, Some(19)));
    }
    assert_eq!(seen_a.lock().unwrap().last().unwrap()[40], 0);
    halves.push(away);
}

/// The second datagram of [`away_rig`], which B gave up unexposed and which
/// was not paid for, is read again once B is back from a reset. The lane has
/// staged it and not exposed it, or B has exposed it and its socket is full.
/// Returns the scripted sockets of A and B too.
#[allow(clippy::type_complexity, reason = "a test's parts")]
fn read_again_rig(
    exposed: bool,
) -> (
    Box<Outbound>,
    TestLog,
    Vec<(EndpointId, Half<Scripted>)>,
    [ScriptedSocket; 2],
    SocketsRx<ScriptedSocket>,
    Arc<karyos_client::HeapWords>,
) {
    let nothing = Budget { bytes: 0, work: 0 };
    let (mut outbound, mut log, mut halves, observers, _seen, rx_b) = abandon_rig();
    let word = guarded(&mut outbound, Some(message_rate(20)));
    for observer in &observers {
        sent(observer, 1);
    }
    commit(&mut log, 0, 1);
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 1).unwrap();
    outbound.withhold_route(0, 1);
    commit(&mut log, 1, 1);
    let _ = outbound
        .serve_routes(&mut halves, nothing, None, 2)
        .unwrap();
    let away = halves.pop().unwrap();
    let _ = outbound.serve_routes(&mut halves, BUDGET, None, 3).unwrap();
    assert_eq!(outbound.submitted_high(0), Some(2 * FRAME));
    halves.push(away);
    let rx_b = reset(&mut halves, 1, rx_b);
    if exposed {
        // B takes the first datagram again, and not the second.
        outbound.withhold_route(0, 8);
        sent(&observers[1], 1);
        for now in 4..7 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
    } else {
        let _ = outbound
            .serve_routes(&mut halves, nothing, None, 4)
            .unwrap();
    }
    let in_flight = outbound.guard_gate().unwrap().in_flight();
    assert_eq!(in_flight, Some(u64::from(exposed)));
    assert!(outbound.routed_pending(0, 1) > 0, "B holds it");
    (outbound, log, halves, observers, rx_b, word)
}

/// karyos#1664: a repair and a staged copy of the same datagram pay once
/// between them: the copy that the repair overtakes takes no tokens, and
/// neither does the repair of one that has paid and waits for its socket. The
/// tokens stay if the copy then never leaves.
#[test]
fn a_repair_and_a_staged_copy_of_a_datagram_pay_once() {
    for (exposed, returned) in [(false, false), (true, false), (true, true)] {
        let case = format!("exposed {exposed}, returned {returned}");
        let (mut outbound, _log, mut halves, [observer_a, observer_b], _rx, _word) =
            read_again_rig(exposed);
        let spent =
            |outbound: &Outbound| 20 - outbound.guard_gate().unwrap().message_tokens().unwrap();
        assert_eq!(spent(&outbound), 1 + u64::from(exposed), "{case}");
        sent(&observer_a, 8);
        assert_eq!(repair_second(&mut outbound, &mut halves, 7), 1, "{case}");
        assert_eq!(spent(&outbound), 2, "{case}");
        if returned {
            outbound.leave_before_serve(1);
        } else {
            sent(&observer_b, 8);
        }
        for now in 8..12 {
            let _ = outbound
                .serve_routes(&mut halves, BUDGET, None, now)
                .unwrap();
        }
        assert_eq!(outbound.routed_pending(0, 1), 0, "{case}");
        assert_eq!(spent(&outbound), 2, "{case}");
    }
}
