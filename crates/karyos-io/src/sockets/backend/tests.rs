// SPDX-License-Identifier: Apache-2.0

//! The sockets backend through the driver's traits, over the scripted
//! socket.

use std::num::NonZeroU16;

use super::*;
use crate::backend::driver::{GroupTx, RxHalf, TxBack, TxHalf};
use crate::backend::{
    Authority, BackendFailure, Capability, CapabilityState, Commit, Exposure, FlushRequest,
    FlushStop, GateDecision, Reason, ReturnReason, SenderGate, SenderToken, TX_REPORT_CAPACITY,
    TxBackend as _, TxFrame, TxItemOutcome, TxOptions, TxQueueConfig, TxQueueId,
};
use crate::sockets::endpoint::{CapabilitySet, InterfaceSel, MulticastConfig};
use crate::sockets::ops::{Errno, SendResult};
use crate::sockets::scripted::{ScriptedSocket, default_probes};

type Scripted = Sockets<ScriptedSocket, Box<dyn FnMut() -> ScriptedSocket>>;

fn nz(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).unwrap()
}

fn address(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A backend whose every endpoint uses the script of the returned handle.
fn backend() -> (Scripted, ScriptedSocket) {
    let script = ScriptedSocket::new();
    let shared = script.observer();
    let mut config = SocketsConfig::new(address(1));
    config.max_datagram = nz(256);
    (
        Sockets::new(config, Box::new(move || shared.observer())),
        script,
    )
}

fn instance(number: u32) -> InstanceId {
    InstanceId::new(number.try_into().unwrap())
}

/// Queues `count` datagrams on a new queue of `tx`, which it returns.
fn queue(tx: &mut impl TxHalf, count: u16) -> TxQueueId {
    let route = tx.add_route(address(7001)).unwrap();
    let config = TxQueueConfig {
        authority: Authority::FIRST,
        route,
        max_pending: nz(count),
        etf: None,
    };
    let queue = tx.open_queue(config).unwrap();
    for token in 0..count {
        let frame = tx.claim_tx(queue, 8).unwrap();
        let commit = Commit {
            len: 8,
            token: SenderToken::new(u64::from(token)),
            options: TxOptions::none(),
        };
        assert!(frame.commit(commit).is_ok());
    }
    queue
}

/// Calls `step` until it is done, with an empty report each time; the
/// returned items' tokens and how often the report was full.
fn drain(mut step: impl FnMut(&mut TxReport) -> Result<Progress, OpenError>) -> (Vec<u64>, u32) {
    let (mut report, mut tokens, mut full) = (TxReport::new(), Vec::new(), 0);
    loop {
        let progress = step(&mut report).unwrap();
        while let Some(entry) = report.pop_front() {
            let reason = ReturnReason::Reset;
            assert_eq!(entry.outcome, TxItemOutcome::Returned { reason });
            tokens.push(entry.token.get());
        }
        match progress {
            Progress::More => full += 1,
            Progress::NotYet => panic!("sockets never wait"),
            Progress::Done => return (tokens, full),
        }
    }
}

#[test]
fn a_reset_over_the_seats_returns_every_item_and_a_reopen_starts_the_next_epoch() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, seats) = backend.open(&request, instance(4)).unwrap();
    assert_eq!(seats.capabilities.instance, instance(4));
    assert_eq!(seats.capabilities.epoch, BackendEpoch::FIRST);
    assert_eq!(seats.capabilities.local, address(7000));

    // The seats open and close on the agent's thread.
    let count = 100;
    let (tx, rx) = std::thread::spawn(move || {
        let mut tx = seats.tx.open().unwrap();
        let rx = seats.rx.open().unwrap();
        queue(&mut tx, count);
        assert_eq!(rx.max_datagram(), 256);
        (
            Box::<SocketsTx<_>>::close(tx),
            Box::<SocketsRx<_>>::close(rx),
        )
    })
    .join()
    .unwrap();

    backend.join(&mut held, tx, rx).unwrap();
    let (tokens, full) = drain(|report| backend.reset(&mut held, report));
    assert_eq!(tokens, (0..u64::from(count)).collect::<Vec<_>>());
    assert!(tokens.len() > TX_REPORT_CAPACITY);
    assert_eq!(full, 1);
    assert_eq!(script.live_descriptors(), 0);

    let seats = backend.reopen(&mut held, &request).unwrap();
    let next = BackendEpoch::FIRST.next().unwrap();
    assert_eq!(seats.capabilities.epoch, next);
    // Halves of the epoch before, with the same instance, are refused.
    let (_, old) = backend.open(&request, instance(4)).unwrap();
    assert_eq!(old.capabilities.epoch, BackendEpoch::FIRST);
    let refused = Err(OpenError::HalvesNotJoined);
    assert_eq!(backend.join(&mut held, old.tx, old.rx), refused);
    assert_eq!(TxHalf::capabilities(&seats.tx), &seats.capabilities);
    assert_eq!(RxHalf::capabilities(&seats.rx), &seats.capabilities);

    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    assert_eq!(
        drain(|report| backend.retire(&mut held, report)),
        (vec![], 0)
    );
    assert_eq!(script.live_descriptors(), 0);
    assert_eq!(
        backend.reopen(&mut held, &request).err(),
        Some(OpenError::Retired)
    );
}

#[test]
fn a_retirement_returns_every_item_one_report_at_a_time() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, mut seats) = backend.open(&request, instance(1)).unwrap();
    queue(&mut seats.tx, 65);
    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let (tokens, full) = drain(|report| backend.retire(&mut held, report));
    assert_eq!((tokens.len(), full), (65, 1));
    assert_eq!(script.live_descriptors(), 0);
}

#[test]
fn a_report_that_is_not_empty_is_answered_with_more_and_changes_nothing() {
    let (mut backend, _script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, mut seats) = backend.open(&request, instance(1)).unwrap();
    queue(&mut seats.tx, 65);
    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let mut report = TxReport::new();
    assert_eq!(backend.reset(&mut held, &mut report), Ok(Progress::More));
    assert_eq!(backend.reset(&mut held, &mut report), Ok(Progress::More));
    let mut returned = 0;
    while report.pop_front().is_some() {
        returned += 1;
    }
    assert_eq!(returned, TX_REPORT_CAPACITY);
    // A retirement does not overtake the reset, nor does a reopen.
    let incomplete = OpenError::ResetIncomplete;
    assert_eq!(backend.retire(&mut held, &mut report), Err(incomplete));
    assert_eq!(backend.reopen(&mut held, &request).err(), Some(incomplete));
    assert_eq!(backend.reset(&mut held, &mut report), Ok(Progress::Done));
    assert!(report.pop_front().is_some());
}

#[test]
fn every_call_that_needs_the_halves_is_refused_while_one_is_out() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, seats) = backend.open(&request, instance(1)).unwrap();
    let (mut other, others) = backend.open(&request, instance(2)).unwrap();
    let mut report = TxReport::new();
    let refused = OpenError::HalvesNotJoined;
    assert_eq!(backend.reset(&mut held, &mut report), Err(refused));
    assert_eq!(backend.retire(&mut held, &mut report), Err(refused));
    assert_eq!(backend.reopen(&mut held, &request).err(), Some(refused));

    // One half of another endpoint, then both, then a second join.
    assert_eq!(backend.join(&mut held, seats.tx, others.rx), Err(refused));
    assert_eq!(script.live_descriptors(), 2);
    drop((seats.rx, others.tx));
    let (_, third) = backend.open(&request, instance(3)).unwrap();
    assert_eq!(backend.join(&mut other, third.tx, third.rx), Err(refused));
    let (mut fourth, seats) = backend.open(&request, instance(4)).unwrap();
    backend.join(&mut fourth, seats.tx, seats.rx).unwrap();
    let (_, fifth) = backend.open(&request, instance(4)).unwrap();
    assert_eq!(backend.join(&mut fourth, fifth.tx, fifth.rx), Err(refused));
    assert_eq!(script.live_descriptors(), 1);
}

#[test]
fn a_reopen_whose_port_was_taken_is_tried_again_at_the_same_or_another() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, seats) = backend.open(&request, instance(1)).unwrap();
    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let _ = drain(|report| backend.reset(&mut held, report));
    let taken = OpenError::Os {
        operation: "bind",
        errno: Errno::ADDRINUSE.raw(),
    };
    let mut epoch = BackendEpoch::FIRST;
    let mut report = TxReport::new();
    for next in [request, EndpointRequest::new(address(7002))] {
        for _try in 0..3 {
            let _ = script.push_open(Err(taken));
            assert_eq!(backend.reopen(&mut held, &request).err(), Some(taken));
            // Joined and closed meanwhile: its reset is still done.
            assert_eq!(script.live_descriptors(), 0);
            assert_eq!(backend.reset(&mut held, &mut report), Ok(Progress::Done));
        }
        let seats = backend.reopen(&mut held, &next).unwrap();
        assert_eq!(seats.capabilities.local, next.local);
        // The failed tries took no epoch.
        epoch = epoch.next().unwrap();
        assert_eq!(seats.capabilities.epoch, epoch);
        backend.join(&mut held, seats.tx, seats.rx).unwrap();
        let _ = drain(|report| backend.reset(&mut held, report));
    }
}

#[test]
fn a_descriptor_that_cannot_be_duplicated_fails_the_open_and_the_reopen() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let refused = OpenError::Os {
        operation: "dup",
        errno: Errno::NOMEM.raw(),
    };
    let _ = script.fail_next_clone(Errno::NOMEM);
    assert_eq!(backend.open(&request, instance(1)).err(), Some(refused));
    assert_eq!(script.live_descriptors(), 0);

    let (mut held, seats) = backend.open(&request, instance(2)).unwrap();
    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let _ = drain(|report| backend.reset(&mut held, report));
    let _ = script.fail_next_clone(Errno::NOMEM);
    assert_eq!(backend.reopen(&mut held, &request).err(), Some(refused));
    // The endpoint is joined still, and its socket closes with it.
    assert_eq!(script.live_descriptors(), 1);
    drop(held);
    assert_eq!(script.live_descriptors(), 0);
}

#[test]
fn a_drop_in_any_state_closes_every_descriptor() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (held, seats) = backend.open(&request, instance(1)).unwrap();
    // The endpoint and the backend go while both halves are out.
    let back: TxBack<Scripted> = Box::<SocketsTx<_>>::close(seats.tx.open().unwrap());
    drop(held);
    assert_eq!(script.live_descriptors(), 2);
    drop((back, seats.rx));
    assert_eq!(script.live_descriptors(), 0);

    let (mut held, seats) = backend.open(&request, instance(2)).unwrap();
    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    drop(backend);
    assert_eq!(script.live_descriptors(), 1);
    drop(held);
    assert_eq!(script.live_descriptors(), 0);
}

#[test]
fn a_request_names_its_fields_and_the_backend_keeps_the_rest() {
    let (backend, _script) = backend();
    let mut request = EndpointRequest::new(address(7000));
    let defaults = SocketsConfig::new(address(7000));
    let expected = SocketsConfig {
        max_datagram: nz(256),
        ..defaults
    };
    assert_eq!(backend.endpoint_config(&request), expected);

    let group = MulticastConfig::new(
        Ipv4Addr::new(239, 1, 1, 1).into(),
        InterfaceSel::Address(Ipv4Addr::LOCALHOST),
    );
    request.multicast = Some(group);
    request.group_tx = Some(GroupTx::new());
    request.etf_route = true;
    request.device = std::num::NonZeroU32::new(3);
    request.tx_slots = nz(5);
    request.max_queues = nz(6);
    request.max_routes = nz(7);
    request.require = CapabilitySet::EMPTY.with(Capability::TxBatch);
    let expected = SocketsConfig {
        multicast: Some(group),
        group_tx: Some(GroupTx::new()),
        etf_route: true,
        device: request.device,
        tx_slots: nz(5),
        max_queues: nz(6),
        max_routes: nz(7),
        require: request.require,
        ..expected
    };
    assert_eq!(backend.endpoint_config(&request), expected);
}

#[test]
fn a_required_capability_that_is_missing_refuses_the_open() {
    let (mut backend, script) = backend();
    let mut request = EndpointRequest::new(address(7000));
    request.require = CapabilitySet::EMPTY.with(Capability::TxBatch);
    let state = CapabilityState::Unavailable(Reason::LibraryApi);
    let mut probes = default_probes(&backend.endpoint_config(&request));
    probes.tx_batch = state;
    let _ = script.push_open(Ok(probes));
    let capability = Capability::TxBatch;
    assert_eq!(
        backend.open(&request, instance(1)).err(),
        Some(OpenError::RequiredCapability { capability, state })
    );
    assert_eq!(script.live_descriptors(), 0);
}

#[test]
fn sockets_always_have_something_to_serve_and_wait_for_halves_without_a_bound() {
    let (mut backend, _script) = backend();
    assert!(backend.poll(0));
    assert!(backend.poll(u64::MAX));
    assert_eq!(backend.detach_bound(), None);
    // The socket's answer, not the default of the trait.
    assert!(backend.isolates_paths());
    assert!(backend.supports_managed_guards());
}

/// The driver over sockets stays `Send`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_backend_over_the_operating_system_is_send() {
    fn send<T: Send>(_: &T) {}
    let backend = Sockets::default();
    send(&backend);
    let held: Option<<Sockets<super::super::OsSocket> as Backend>::Endpoint> = None;
    send(&held);
}

/// An error that a shared handle received stops the half as its own poll
/// would, until the reset; a transient one does not.
#[test]
fn an_error_of_a_shared_handle_stops_the_half_until_the_reset() {
    let (mut backend, _script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, mut seats) = backend.open(&request, instance(1)).unwrap();
    for transient in [Errno::AGAIN, Errno::INTR, Errno::NOBUFS, Errno::CONNREFUSED] {
        RxHalf::shared_recv_failed(&mut seats.rx, transient);
        assert_eq!(RxHalf::failure(&seats.rx), None, "{transient:?}");
    }
    RxHalf::shared_recv_failed(&mut seats.rx, Errno::CONNABORTED);
    let failure = Some(BackendFailure::Os {
        operation: "recv",
        errno: Errno::CONNABORTED.raw(),
    });
    assert_eq!(RxHalf::failure(&seats.rx), failure);
    // Asking did not clear it, and a second error leaves the first failure.
    for later in [Errno::BADF, Errno::INTR] {
        RxHalf::shared_recv_failed(&mut seats.rx, later);
        assert_eq!(RxHalf::failure(&seats.rx), failure, "{later:?}");
    }
    assert_eq!(TxHalf::failure(&seats.tx), None);

    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let _ = drain(|report| backend.reset(&mut held, report));
    let seats = backend.reopen(&mut held, &request).unwrap();
    assert_eq!(RxHalf::failure(&seats.rx), None);
}

struct Permit;

impl SenderGate for Permit {
    fn check(&mut self, _: &Exposure<'_>) -> GateDecision {
        let count = NonZeroU16::MIN;
        GateDecision::Permit { count }
    }
}

#[test]
fn a_send_that_ends_the_endpoint_is_the_failure_of_the_tx_half_until_the_reset() {
    let (mut backend, script) = backend();
    let request = EndpointRequest::new(address(7000));
    let (mut held, mut seats) = backend.open(&request, instance(1)).unwrap();
    let queue = queue(&mut seats.tx, 1);
    assert_eq!(TxHalf::failure(&seats.tx), None);
    script.push_send(SendResult::Error(Errno::BADF));
    let request_one = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MIN,
        max_bytes: 8,
    };
    let mut report = TxReport::new();
    let FlushStop::Failed(failure) = seats.tx.flush(request_one, &mut Permit, &mut report).stop
    else {
        panic!("the flush did not fail");
    };
    // Asking does not clear it, and the next flush leaves it.
    assert_eq!(TxHalf::failure(&seats.tx), Some(failure));
    script.push_send(SendResult::Error(Errno::INVAL));
    let mut report = TxReport::new();
    let again = seats.tx.flush(request_one, &mut Permit, &mut report);
    assert_eq!(again.stop, FlushStop::Failed(failure));
    assert_eq!(TxHalf::failure(&seats.tx), Some(failure));
    assert_eq!(RxHalf::failure(&seats.rx), None);

    backend.join(&mut held, seats.tx, seats.rx).unwrap();
    let _ = drain(|report| backend.reset(&mut held, report));
    let seats = backend.reopen(&mut held, &request).unwrap();
    assert_eq!(TxHalf::failure(&seats.tx), None);
}
