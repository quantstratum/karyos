// SPDX-License-Identifier: Apache-2.0

//! The end of a guard sender whose destinations were removed before it
//! (karyos#1758): their queues are in the lists already.

use super::super::super::super::ended::SenderEnd;
use super::*;

/// How often a reset was asked for.
fn resets_asked(fan: &mut Fan) -> usize {
    let mut asked = 0;
    fan.sender.request_resets(|_, _| {
        asked += 1;
        true
    });
    asked
}

impl Fan {
    fn end(&mut self) -> Arc<SenderEnd> {
        let end = self.guarded();
        self.end_now();
        end
    }

    /// The publication is of a guard sender, as from its start.
    fn guarded(&mut self) -> Arc<SenderEnd> {
        let end = Arc::new(SenderEnd::default());
        self.sender.publications[0].set_guard_end(7, Arc::clone(&end));
        end
    }

    fn end_now(&mut self) {
        let registration = identity().registration_id;
        let _: AgentEvent<Os> = self.sender.remove(ENDPOINT, alias(), registration);
    }

    /// A copy of unknown exposure to a destination. Returns it.
    fn doubt(&mut self) -> SocketAddr {
        self.append(1);
        self.accept(1);
        self.unknown();
        self.duty();
        self.sent()[1].0
    }
}

/// The destination was removed, and its queue is still in flight when the publication
/// ends. The end waits for it, although the queues of all others are closed.
#[test]
fn an_end_waits_for_the_queues_of_a_removed_destination() {
    let mut fan = Fan::live(false, None);
    let end = fan.guarded();
    let lost = fan.doubt();
    fan.sender.close_in_flight = 1;
    fan.remove(lost);
    fan.duty();
    assert_eq!(fan.sender.closing_again.len(), 1);
    fan.end_now();
    // The first try is of the removed destination's.
    fan.sender.close_in_flight = 1;
    fan.duty();
    assert_eq!(fan.applied().1, 1);
    let nothing = [Some(EndedBefore::default())];
    assert!(!end.proven(|| Some(1), &nothing));
    fan.duty();
    assert!(end.proven(|| Some(1), &nothing));
}

/// The queue of the removed destination was lost before the end: nothing here can say
/// that its work is over, so the reset is asked for, and it alone proves it.
#[test]
fn work_without_a_queue_waits_for_the_endpoint() {
    let mut fan = Fan::live(false, None);
    let lost = fan.doubt();
    fan.sender.close_in_flight = 1;
    fan.remove(lost);
    fan.duty();
    fan.sender.closing_again.clear();
    let end = fan.end();
    fan.sender.close_in_flight = 0;
    fan.duty();
    fan.duty();
    let ended = EndedBefore::default();
    let words = [Some(ended.clone())];
    assert!(!end.proven(|| Some(fan.applied().1), &words));
    let mut asked = 0;
    fan.sender.request_resets(|_, _| {
        asked += 1;
        true
    });
    assert_eq!(asked, 1);
    ended.reset(BackendEpoch::FIRST);
    assert!(end.proven(|| Some(fan.applied().1), &words));
}

/// A destination is retired, then the endpoint is reset, and the part of the end is of
/// the new epoch: its own queues settle it. The entry of the old epoch does not hold
/// it back.
#[test]
fn an_entry_of_an_earlier_epoch_holds_no_end_back() {
    let mut fan = Fan::live(false, None);
    let first = fan.doubt();
    fan.sender.close_in_flight = 1;
    fan.remove(first);
    fan.duty();
    let old = fan.sender.closing_again[0];
    fan.reset();
    fan.duty();
    let _ = fan.sent();
    fan.append(1);
    fan.unknown();
    fan.duty();
    assert_eq!(fan.gate().in_flight(), Some(1));
    // As if its close had not been tried since.
    fan.sender.closing_again.push(old);
    let end = fan.end();
    let nothing = [Some(EndedBefore::default())];
    assert!(!end.proven(|| Some(1), &nothing));
    fan.duty();
    assert!(end.proven(|| Some(1), &nothing));
}

/// After a reset one destination does not open again and keeps its queue of the first
/// epoch. The other one opens, has work in doubt and is removed, so its queue is in the
/// close list only. The part of the end is of the new epoch all the same: the reset
/// before it proves nothing.
#[test]
fn a_destination_that_stayed_in_the_epoch_before_does_not_date_the_end() {
    let mut fan = Fan::live(false, None);
    let end = fan.guarded();
    fan.reset();
    let (_, Half::Tx(tx)) = &mut fan.halves[0] else {
        panic!("the TX half");
    };
    // Room for one route: that of the first destination.
    let mut others = (1..=u16::MAX).map(|port| SocketAddr::from(([127, 0, 0, 9], port)));
    let mut last = None;
    while let Ok(route) = tx.add_route(others.next().unwrap()) {
        last = Some(route);
    }
    tx.remove_route(last.unwrap()).unwrap();
    fan.duty();
    let _ = fan.sent();
    fan.append(1);
    fan.unknown();
    fan.duty();
    assert_eq!(fan.gate().in_flight(), Some(1));
    let mut epochs = Vec::new();
    fan.sender.publications[0].opened_resources(|opened| epochs.push(opened.epoch.get().get()));
    assert_eq!(epochs, [2, 1], "only the first one opened again");
    fan.sender.close_in_flight = 1;
    fan.remove(a());
    fan.duty();
    fan.end_now();
    let ended = EndedBefore::default();
    ended.reset(BackendEpoch::FIRST);
    let words = [Some(ended.clone())];
    assert!(
        !end.proven(|| Some(1), &words),
        "the epoch before proves nothing"
    );
    fan.duty();
    assert!(end.proven(|| Some(1), &words), "its queue closed");
}

/// Every destination was removed, so the publication holds nothing at its end. What it
/// had exposed still has its epoch: a closed queue settles it, or the ordinary reset.
#[test]
fn an_end_without_destinations_keeps_the_epoch_of_its_work() {
    for lost in [false, true] {
        let mut fan = Fan::live(false, None);
        let end = fan.guarded();
        let _ = fan.doubt();
        fan.sender.close_in_flight = 2;
        fan.remove(a());
        fan.remove(b());
        fan.duty();
        assert_eq!(fan.sender.closing_again.len(), 2);
        if lost {
            fan.sender.closing_again.clear();
        }
        fan.end_now();
        let ended = EndedBefore::default();
        let words = [Some(ended.clone())];
        assert!(!end.proven(|| Some(1), &words), "{lost}");
        fan.duty();
        assert_eq!(end.proven(|| Some(1), &words), !lost, "{lost}");
        assert_eq!(resets_asked(&mut fan), usize::from(lost), "{lost}");
        ended.reset(BackendEpoch::FIRST);
        assert!(end.proven(|| Some(1), &words), "{lost}");
    }
}

/// The list of the ended parts is full. The queues close, but nobody tells the end, so
/// the endpoint has to prove the part: its reset is asked for.
#[test]
fn an_end_without_a_place_in_the_list_asks_for_the_reset() {
    let mut fan = Fan::live(false, None);
    let _ = fan.doubt();
    fan.sender.ending = Vec::new();
    let end = fan.end();
    fan.duty();
    assert!(fan.sender.closing.is_empty() && fan.sender.closing_again.is_empty());
    let ended = EndedBefore::default();
    let words = [Some(ended.clone())];
    assert!(!end.proven(|| Some(1), &words));
    assert_eq!(resets_asked(&mut fan), 1);
    ended.reset(BackendEpoch::FIRST);
    assert!(end.proven(|| Some(1), &words));
}
