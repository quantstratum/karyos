// SPDX-License-Identifier: Apache-2.0

//! What an endpoint proves of the work exposed on it (karyos#1758): only what its
//! backend finished, or what went with the endpoint and both halves.

use super::*;
use crate::agents::ended::EndedBefore;

/// The epochs that the endpoint has proven: none, the first, or all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proven {
    Nothing,
    First,
    All,
}

fn proven(ended: &EndedBefore) -> Proven {
    let second = BackendEpoch::FIRST.next().unwrap();
    match [BackendEpoch::FIRST, second].map(|epoch| ended.proves(epoch)) {
        [false, false] => Proven::Nothing,
        [true, false] => Proven::First,
        [true, true] => Proven::All,
        [false, true] => panic!("a later epoch ended before an earlier one"),
    }
}

/// An open endpoint over `backend`, and what it proves.
fn opened(backend: Local) -> (Rig, EndpointId, Arc<Mutex<Device>>, EndedBefore) {
    let device = Arc::clone(&backend.device);
    let mut rig = Rig::new(backend);
    let (id, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(id));
    let ended = rig.endpoints.ended_before(id).unwrap();
    assert_eq!(proven(&ended), Proven::Nothing);
    (rig, id, device, ended)
}

/// Neither the call for the halves, nor their return, nor a backend that is still at
/// it proves anything. Its last answer does. The next epoch is not over then.
#[test]
fn only_a_finished_reset_or_retirement_ends_an_epoch() {
    for (call, expected) in [(Call::Reset, Proven::First), (Call::Retire, Proven::All)] {
        let (mut rig, id, device, ended) = opened(Local::new());
        device.lock().unwrap().busy = Some((call, Ok(())));
        rig.ask(call, id).unwrap();
        assert_eq!(proven(&ended), Proven::Nothing, "{call:?}: called back");
        for _ in 0..3 {
            assert_eq!(rig.turn(0), [], "{call:?}");
            assert_eq!(proven(&ended), Proven::Nothing, "{call:?}: at it");
        }
        device.lock().unwrap().busy = None;
        let _ = rig.next();
        assert_eq!(proven(&ended), expected, "{call:?}");
    }
}

/// Each reset ends its own epoch.
#[test]
fn a_second_reset_ends_the_second_epoch() {
    let (mut rig, id, _device, ended) = opened(Local::new());
    for expected in [Proven::First, Proven::All] {
        rig.ask(Call::Reset, id).unwrap();
        assert!(matches!(rig.next(), EndpointEvent::Reopened { .. }));
        assert_eq!(proven(&ended), expected);
        let again = rig.endpoints.ended_before(id).unwrap();
        assert_eq!(proven(&again), expected, "one for the endpoint");
    }
    assert!(!ended.proves(BackendEpoch::FIRST.next().unwrap().next().unwrap()));
}

/// The reset had ended the epoch, whatever comes of the reopen.
#[test]
fn a_reopen_that_waits_or_fails_leaves_the_proof() {
    // Its address is in use, so it waits.
    let error = OpenError::Os {
        operation: "bind",
        errno: Errno::ADDRINUSE.raw(),
    };
    for (error, waits) in [(error, true), (OpenError::NoCapacity, false)] {
        let (mut rig, id, device, ended) = opened(Local::new());
        device.lock().unwrap().busy = Some((Call::Reopen, Err(error)));
        rig.ask(Call::Reset, id).unwrap();
        let _ = rig.turn(0);
        assert_eq!(rig.endpoints.is_empty(), !waits);
        assert_eq!(proven(&ended), Proven::First, "{waits}");
        if waits {
            rig.endpoints.retire(&rig.links, id).unwrap();
            assert!(rig.endpoints.is_empty());
            assert_eq!(proven(&ended), Proven::First, "no half of the second one");
        }
    }
}

/// The endpoint failed once both halves were back: it was dropped with all that the
/// backend had of it, so nothing is left to submit.
#[test]
fn an_endpoint_that_failed_whole_ends_every_epoch() {
    for (ask, fails) in [
        (Call::Reset, Call::Join),
        (Call::Retire, Call::Join),
        (Call::Reset, Call::Reset),
        (Call::Retire, Call::Retire),
    ] {
        let (mut rig, id, device, ended) = opened(Local::new());
        device.lock().unwrap().busy = Some((fails, Err(OpenError::BoundExpired)));
        rig.ask(ask, id).unwrap();
        assert!(matches!(rig.next(), EndpointEvent::Failed { .. }));
        assert_eq!(proven(&ended), Proven::All, "{ask:?} {fails:?}");
    }
}

/// A half that is out past the bound can still submit, and what it gives back later
/// is dropped without a word: the endpoint never proves anything.
#[test]
fn an_endpoint_that_failed_with_a_half_out_proves_nothing() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let mut backend = Local::new();
        backend.detach_bound = Some(BOUND);
        let (mut rig, id, _device, ended) = opened(backend);
        rig.ask(Call::Reset, id).unwrap();
        if agent == AgentKind::Receiver {
            rig.work(AgentKind::Sender);
        }
        assert_eq!(rig.poll(0), []);
        assert!(matches!(
            rig.poll(100)[..],
            [EndpointEvent::Failed {
                error: EndpointError::DetachBound { .. },
                ..
            }]
        ));
        assert_eq!(proven(&ended), Proven::Nothing, "{agent:?}");
        assert_eq!(rig.turn(100), [], "late");
        assert_eq!(proven(&ended), Proven::Nothing, "{agent:?}: late");
    }
}

/// One seat of the second epoch does not open. The other half may have been used
/// before it is called back, so that epoch is over only once it is closed.
#[test]
fn a_seat_that_does_not_open_again_ends_the_epoch_once_the_other_half_is_back() {
    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let (mut rig, id, _device, ended) = opened(Local::new());
        rig.endpoints.backend_mut().refuse = Some(agent);
        rig.ask(Call::Reset, id).unwrap();
        let event = loop {
            assert_ne!(proven(&ended), Proven::All, "{agent:?}: too early");
            if let Some(event) = rig.turn(0).pop() {
                break event;
            }
        };
        assert!(matches!(event, EndpointEvent::Failed { .. }), "{event:?}");
        assert_eq!(proven(&ended), Proven::All, "{agent:?}");
    }
}

/// A stop goes on with what had begun. A reset that ends there proves its epoch,
/// though its endpoint does not count as retired, and one endpoint proves nothing for
/// another.
#[test]
fn a_stop_tells_what_it_ended() {
    for (call, fails, expected) in [
        (None, None, Proven::All),
        (Some(Call::Retire), None, Proven::All),
        (Some(Call::Reset), None, Proven::First),
        (None, Some(Call::Join), Proven::All),
        (None, Some(Call::Retire), Proven::All),
        (Some(Call::Reset), Some(Call::Reset), Proven::All),
    ] {
        let what = format!("{call:?} {fails:?}");
        let (mut rig, id, device, ended) = opened(Local::new());
        if let Some(call) = call {
            device.lock().unwrap().busy = Some((call, Ok(())));
            rig.ask(call, id).unwrap();
            assert_eq!(rig.turn(0), []);
        }
        assert_eq!(proven(&ended), Proven::Nothing, "{what}");
        device.lock().unwrap().busy = fails.map(|call| (call, Err(OpenError::BoundExpired)));
        let retired = usize::from(fails.is_none() && call != Some(Call::Reset));
        assert_eq!(rig.stop(), retired, "{what}");
        assert_eq!(proven(&ended), expected, "{what}");
    }
}

/// Between the reopen and the attachment the table has both seats, so they go with the
/// endpoint. Once they are posted an agent could have opened one.
#[test]
fn a_stop_ends_an_endpoint_whose_seats_it_still_has() {
    for posted in [false, true] {
        let (mut rig, id, _device, ended) = opened(Local::new());
        rig.ask(Call::Reset, id).unwrap();
        while proven(&ended) == Proven::Nothing {
            assert_eq!(rig.turn(0), []);
        }
        if posted {
            assert_eq!(rig.poll(0), []);
        }
        assert_eq!(rig.stop(), 0, "{posted}");
        let expected = if posted { Proven::First } else { Proven::All };
        assert_eq!(proven(&ended), expected, "{posted}");
    }
}

/// A half that the stop does not find proves nothing.
#[test]
fn a_stop_without_a_half_proves_nothing() {
    let (mut rig, _id, _device, ended) = opened(Local::new());
    let (_, halves) = rig.agents.as_mut().unwrap();
    let kept = halves.sender.take_halves().next();
    assert!(kept.is_some());
    assert_eq!(rig.stop(), 0);
    assert_eq!(proven(&ended), Proven::Nothing);
}

/// An agent that answers without the half says nothing of where it is, at the reset and
/// also after it, when the other seat of the second epoch did not open.
#[test]
fn a_half_that_does_not_come_back_proves_nothing() {
    for refused in [false, true] {
        let (mut rig, id, _device, ended) = opened(Local::new());
        if refused {
            rig.endpoints.backend_mut().refuse = Some(AgentKind::Receiver);
        }
        rig.ask(Call::Reset, id).unwrap();
        // Until the sender has the half that is then lost.
        let kept = loop {
            let (_, halves) = rig.agents.as_mut().unwrap();
            if (!refused || proven(&ended) == Proven::First)
                && let Some(kept) = halves.sender.take_halves().next()
            {
                break kept;
            }
            assert_eq!(rig.turn(0), [], "{refused}");
        };
        let before = proven(&ended);
        let EndpointEvent::Failed { error, .. } = rig.next() else {
            panic!("{refused}: not failed");
        };
        assert_eq!(matches!(error, EndpointError::HalfMissing), !refused);
        assert_eq!(proven(&ended), before, "{refused}");
        drop(kept);
    }
}

/// The sender is gone when its half has to come back, as the other seat of the second
/// epoch did not open. What it had can still be open.
#[test]
fn an_agent_that_is_gone_proves_nothing_for_its_half() {
    let (mut rig, id, _device, ended) = opened(Local::new());
    rig.endpoints.backend_mut().refuse = Some(AgentKind::Receiver);
    rig.ask(Call::Reset, id).unwrap();
    while proven(&ended) == Proven::Nothing {
        assert_eq!(rig.turn(0), []);
    }
    // Both seats are posted. The table has not read the answers.
    assert_eq!(rig.poll(0), []);
    let (mut agents, mut halves) = rig.agents.take().unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    drop(agents);
    let kept = halves.sender.take_halves().next();
    assert!(kept.is_some());
    let failed = (0..3).find_map(|_| rig.poll(0).pop());
    let refused =
        |error: &EndpointError| matches!(error, EndpointError::Open(error) if *error == REFUSED);
    assert!(
        matches!(&failed, Some(EndpointEvent::Failed { error, .. }) if refused(error)),
        "{failed:?}"
    );
    assert_eq!(proven(&ended), Proven::First);
}

/// The address says nothing: another endpoint there, open or ended, proves nothing
/// for the one before it.
#[test]
fn an_endpoint_proves_nothing_for_an_earlier_one_at_its_address() {
    let mut backend = Local::new();
    backend.detach_bound = Some(BOUND);
    let (mut rig, first, _device, ended) = opened(backend);
    let at = rig.endpoints.local_address(first);
    rig.ask(Call::Retire, first).unwrap();
    assert_eq!(rig.poll(0), []);
    assert!(matches!(
        rig.poll(100)[..],
        [EndpointEvent::Failed {
            error: EndpointError::DetachBound { .. },
            ..
        }]
    ));
    // The late halves go.
    assert_eq!(rig.turn(100), []);
    let (second, _observer) = rig.open();
    assert_eq!(rig.next(), EndpointEvent::Opened(second));
    assert_eq!(rig.endpoints.local_address(second), at);
    let later = rig.endpoints.ended_before(second).unwrap();
    rig.ask(Call::Retire, second).unwrap();
    assert!(matches!(rig.next(), EndpointEvent::Retired { .. }));
    assert_eq!(proven(&later), Proven::All);
    assert_eq!(proven(&ended), Proven::Nothing);
}
