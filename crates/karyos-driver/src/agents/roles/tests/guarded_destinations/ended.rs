// SPDX-License-Identifier: Apache-2.0

//! The end of a guard sender whose destinations were removed before it
//! (karyos#1758): their queues are in the lists already.

use super::super::super::super::ended::SenderEnd;
use super::*;

impl Fan {
    fn end(&mut self) -> Arc<SenderEnd> {
        let end = Arc::new(SenderEnd::default());
        self.sender.publications[0].set_guard_end(7, Arc::clone(&end));
        let registration = identity().registration_id;
        let _: AgentEvent<Os> = self.sender.remove(ENDPOINT, alias(), registration);
        end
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
    let end = Arc::new(SenderEnd::default());
    fan.sender.publications[0].set_guard_end(7, Arc::clone(&end));
    let lost = fan.doubt();
    fan.sender.close_in_flight = 1;
    fan.remove(lost);
    fan.duty();
    assert_eq!(fan.sender.closing_again.len(), 1);
    let registration = identity().registration_id;
    let _: AgentEvent<Os> = fan.sender.remove(ENDPOINT, alias(), registration);
    // The first try is of the removed destination's.
    fan.sender.close_in_flight = 1;
    fan.duty();
    assert_eq!(fan.applied().1, 1);
    let nothing = [Some(EndedBefore::default())];
    assert!(!end.proven(1, &nothing));
    fan.duty();
    assert!(end.proven(1, &nothing));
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
    assert!(!end.proven(fan.applied().1, &words));
    let mut asked = 0;
    fan.sender.request_resets(|_, _| {
        asked += 1;
        true
    });
    assert_eq!(asked, 1);
    ended.reset(BackendEpoch::FIRST);
    assert!(end.proven(fan.applied().1, &words));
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
    assert!(!end.proven(1, &nothing));
    fan.duty();
    assert!(end.proven(1, &nothing));
}
