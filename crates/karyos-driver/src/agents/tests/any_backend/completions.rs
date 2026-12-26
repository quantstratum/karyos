// SPDX-License-Identifier: Apache-2.0

//! The sender asks each TX half for its completions (karyos#1588).

use karyos_io::backend::SendError;
use karyos_io::sockets::endpoint::MAX_TX_SLOTS;
use karyos_sys::alloc_count::count_allocations;

use super::*;

impl Rig {
    /// One cycle of the sender alone; returns its work.
    fn send(&mut self) -> u32 {
        let (agents, halves) = self.agents.as_mut().unwrap();
        agents.sender.do_work(&mut halves.sender, 0).unwrap()
    }

    fn failed_late(&self) -> u64 {
        let counters = self.agents.as_ref().unwrap().0.sender.counters();
        assert_eq!(counters.send_failures, 0, "no control failed");
        counters.sends_failed_late
    }
}

/// The halves that were asked since the last look, and that each could complete
/// all that an endpoint can have in flight, and do two things beside.
fn asked(device: &Mutex<Device>) -> Vec<InstanceId> {
    let mut asked: Vec<_> = std::mem::take(&mut device.lock().unwrap().completed)
        .into_iter()
        .map(|(instance, budget)| {
            assert!(budget.datagrams() >= u32::from(MAX_TX_SLOTS), "{budget:?}");
            assert!(budget.ops() >= 2, "{budget:?}");
            instance
        })
        .collect();
    asked.sort_by_key(|instance| instance.get());
    asked
}

fn released(epoch: BackendEpoch) -> TxEvent {
    TxEvent::Released {
        id: SubmissionId::new(InstanceId::FIRST, epoch, 0, NonZeroU64::MIN),
        token: SenderToken::new(1),
    }
}

fn result(epoch: BackendEpoch, result: Result<(), SendError>) -> TxEvent {
    TxEvent::SendResult {
        id: SubmissionId::new(InstanceId::FIRST, epoch, 0, NonZeroU64::MIN),
        token: SenderToken::new(1),
        result,
    }
}

/// One call for each half that the sender holds and each cycle, though nothing
/// is sent, and it is no work. A sender whose commands have the smallest budget
/// still leaves a backend room for work of its own.
#[test]
fn an_idle_sender_asks_each_half_once_in_a_cycle() {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let config = AgentConfig {
        command_budget: 1,
        ..AgentConfig::default()
    };
    let mut rig = Rig::with(backend, config);
    assert_eq!(rig.send(), 0);
    assert_eq!(asked(&device), [], "no half yet");
    let first = InstanceId::FIRST;
    let second = first.next().unwrap();
    let (gone, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(gone));
    let (other, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(other));
    let _ = asked(&device);
    for _ in 0..3 {
        assert_eq!(rig.send(), 0);
        assert_eq!(asked(&device), [first, second]);
    }
    rig.ask(Call::Retire, gone).unwrap();
    assert!(matches!(rig.next(), EndpointEvent::Retired { .. }));
    let _ = asked(&device);
    assert_eq!(rig.send(), 0);
    assert_eq!(asked(&device), [second]);
}

/// A call counts as work for what came back, not for asking: an agent over a
/// backend that asks its device in every call still sleeps.
#[test]
fn only_what_came_back_is_work() {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    let now = BackendEpoch::FIRST;
    for (events, datagrams, work) in [
        (vec![], 0, 0),
        (vec![], 2, 2),
        (vec![released(now)], 1, 1),
        (vec![result(now, Ok(())), released(now)], 1, 2),
    ] {
        let mut told = device.lock().unwrap();
        told.events = events;
        told.spends = Spent {
            datagrams,
            bytes: 9,
            ops: 7,
        };
        drop(told);
        assert_eq!(rig.send(), work);
        assert_eq!(rig.send(), 0);
    }
}

/// A datagram that the device took and did not send is counted, apart from the
/// controls that were never handed over. What belongs to the epoch before a
/// reset changes nothing.
#[test]
fn a_datagram_that_fails_late_is_counted_in_its_own_epoch() {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    let failed = Err(SendError::AddressUnavailable);
    let first = BackendEpoch::FIRST;
    device.lock().unwrap().events = vec![
        released(first),
        result(first, Ok(())),
        result(first, failed),
        result(first, failed),
    ];
    let _ = rig.send();
    assert_eq!(rig.failed_late(), 2);

    rig.ask(Call::Reset, id).unwrap();
    assert!(matches!(rig.next(), EndpointEvent::Reopened { .. }));
    device.lock().unwrap().events = vec![released(first), result(first, failed)];
    let _ = rig.send();
    assert_eq!(rig.failed_late(), 2, "the epoch before the reset");
    let second = first.next().unwrap();
    device.lock().unwrap().events = vec![result(second, failed)];
    let _ = rig.send();
    assert_eq!(rig.failed_late(), 3);
}

#[test]
fn asking_for_completions_allocates_nothing() {
    let backend = Local::new();
    let device = Arc::clone(&backend.device);
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    device.lock().unwrap().completed = Vec::with_capacity(8);
    device.lock().unwrap().order = Vec::with_capacity(8);
    device.lock().unwrap().events = vec![released(BackendEpoch::FIRST)];
    for work in [1, 0] {
        assert_eq!(count_allocations(|| rig.send()), (work, 0));
    }
}
