// SPDX-License-Identifier: Apache-2.0

//! What the sender agent tells of a guard sender that ended with work in flight, and
//! what settles it (karyos#1758): its closed queues or its endpoint, for each part.

use super::super::super::super::ended::SenderEnd;
use super::*;
use crate::agents::CLOSE_IN_FLIGHT_TIMEOUT;

/// The guard sender of the rig's publication.
const SENDER: u64 = 7;

impl Rig {
    /// Removes the publication, whose guard sender is [`SENDER`].
    fn end(&mut self) -> Arc<SenderEnd> {
        let end = Arc::new(SenderEnd::default());
        self.sender.publications[0].set_guard_end(SENDER, Arc::clone(&end));
        assert!(!end.told());
        let registration = super::super::identity().registration_id;
        let _: AgentEvent<Os> = self.sender.remove(EndpointId(1), alias(), registration);
        assert!(end.told());
        end
    }

    /// Whether the driver would find the sender settled.
    fn proven(&self, end: &SenderEnd) -> bool {
        let endpoints: Vec<_> = self.ended.iter().cloned().map(Some).collect();
        end.proven(|| Some(self.applied().1), &endpoints)
    }

    /// The endpoints whose reset is asked for now.
    fn resets(&mut self) -> Vec<EndpointId> {
        let mut asked = Vec::new();
        self.sender.request_resets(|endpoint, _| {
            asked.push(endpoint);
            true
        });
        asked
    }
}

/// Nothing was in flight: the last cell says so, and no proof is needed.
#[test]
fn an_end_with_nothing_in_flight_is_settled_at_once() {
    let mut rig = Rig::settled(2);
    rig.close();
    rig.cycles(1);
    let end = rig.end();
    assert_eq!(rig.applied(), (3, 0));
    assert!(rig.proven(&end));
}

/// The queues close, and that settles the end without a reset. While one of them is
/// still in flight it does not.
#[test]
fn closed_queues_settle_an_end() {
    for paths in [1, 2] {
        let mut rig = Rig::new(paths, Doubt::Unknown);
        rig.close();
        rig.cycles(1);
        rig.sender.close_in_flight = 3 * paths;
        let end = rig.end();
        assert_eq!(rig.applied(), (3, 1));
        for _ in 0..3 {
            assert!(!rig.proven(&end), "{paths}");
            rig.cycles(1);
        }
        assert!(!rig.proven(&end), "{paths}: the last try was in flight");
        rig.cycles(1);
        assert!(rig.proven(&end), "{paths}");
        assert_eq!(rig.applied(), (3, 1), "the cell is not written again");
        assert_eq!(rig.resets(), []);
    }
}

/// Two endpoints: one part ends with its queues, the other one, whose half is away,
/// with the reset. Neither proves the other.
#[test]
fn each_endpoint_of_an_end_has_its_own_proof() {
    for away in [0, 1] {
        for reset_first in [false, true] {
            let what = format!("{away} {reset_first}");
            let mut rig = Rig::new(2, Doubt::AllBlocked);
            let _ = rig.halves.remove(away);
            rig.sender.close_in_flight = 1;
            let end = rig.end();
            assert_eq!(rig.applied().1, 2, "{what}");
            if reset_first {
                rig.ended[away].reset(BackendEpoch::FIRST);
                assert!(!rig.proven(&end), "{what}");
                rig.cycles(3);
            } else {
                rig.cycles(3);
                assert!(!rig.proven(&end), "{what}");
                rig.ended[1 - away].reset(BackendEpoch::FIRST);
                assert!(!rig.proven(&end), "{what}: the other one");
                rig.ended[away].reset(BackendEpoch::FIRST);
            }
            assert!(rig.proven(&end), "{what}");
        }
    }
}

/// The second of two paths was reset before: its DATA is of the epoch that it is open
/// in, not of that of the first path.
#[test]
fn each_path_of_an_end_has_its_own_epoch() {
    let mut rig = Rig::settled(2);
    rig.reset_path(1, End::Expired);
    rig.cycles(1);
    rig.answer();
    rig.commit(2);
    rig.cycles(2);
    let gate = rig.sender.publications[0].guard_gate().unwrap();
    assert!(gate.data_in_flight(1), "a copy without room");
    let mut epochs = Vec::new();
    rig.sender.publications[0].opened_resources(|opened| epochs.push(opened.epoch));
    assert_ne!(epochs[0], epochs[1]);
    // No queue closes: only the endpoints prove.
    rig.halves.clear();
    let end = rig.end();
    for ended in &rig.ended {
        ended.reset(BackendEpoch::FIRST);
    }
    assert!(!rig.proven(&end), "it is of a later epoch");
    rig.ended[1].reset(epochs[1]);
    assert!(rig.proven(&end));
}

/// The DATA of an endpoint is of the epoch before its reset, a control of the one
/// after it. The word of the endpoint ends the first, the queue the second.
#[test]
fn data_and_controls_of_an_end_have_their_own_epochs() {
    for queue_first in [false, true] {
        let mut rig = Rig::new(1, Doubt::Unknown);
        rig.expire();
        rig.sender.publications[0].fail_route_open(0, true);
        rig.reset_path(0, End::Expired);
        rig.cycles(1);
        assert_eq!(rig.in_flight(), 1, "an open lane keeps it");
        rig.routes(0).hold_closes = true;
        rig.observers[0].push_send(SendResult::OutOfAbi { proven: 0 });
        assert_eq!(rig.announce(0), super::super::super::Sent::Uncertain);
        assert_eq!(rig.in_flight(), 2);
        let end = rig.end();
        rig.cycles(2);
        assert!(!rig.proven(&end));
        if queue_first {
            rig.routes(0).hold_closes = false;
            rig.cycles(1);
            assert!(!rig.proven(&end), "the DATA waits for the endpoint");
            rig.ended[0].reset(BackendEpoch::FIRST);
        } else {
            rig.ended[0].reset(BackendEpoch::FIRST);
            assert!(!rig.proven(&end), "the control is of the next epoch");
            rig.routes(0).hold_closes = false;
            rig.cycles(1);
        }
        assert!(rig.proven(&end), "{queue_first}");
    }
}

/// The endpoint was reset and the queues did not open again. What was in flight is of the
/// epoch that is over: the end is settled, and asks for no other reset.
#[test]
fn an_end_after_a_failed_reopen_asks_for_no_reset() {
    for paths in [1, 2] {
        let mut rig = Rig::new(paths, Doubt::Unknown);
        rig.expire();
        for path in 0..rig.ended.len() {
            rig.sender.publications[0].fail_route_open(path, true);
            rig.ended[path].reset(BackendEpoch::FIRST);
            rig.reset_path(path, End::Expired);
        }
        rig.cycles(1);
        let _ = rig.resets();
        let end = rig.end();
        assert!(rig.proven(&end), "{paths}");
        for _ in 0..3 {
            rig.cycles(1);
            assert_eq!(rig.resets(), [], "{paths}");
        }
        assert!(rig.proven(&end), "{paths}");
    }
}

/// The last queue closes and its route does not go, since another queue uses it. The
/// work is over all the same, and nobody asks for a reset.
#[test]
fn a_route_that_stays_holds_no_end_back() {
    use karyos_io::backend::driver::TxHalf;
    use karyos_io::backend::{Authority, TxQueueConfig};

    let mut rig = Rig::new(1, Doubt::Unknown);
    let mut route = None;
    rig.sender.publications[0].opened_resources(|opened| route = Some(opened.route));
    let Half::Tx(tx) = &mut rig.halves[0].1 else {
        panic!("not a TX half");
    };
    let one = std::num::NonZeroU16::MIN;
    let config = TxQueueConfig::new(Authority::FIRST, route.unwrap(), one);
    let _ = tx.open_queue(config).unwrap();
    let end = rig.end();
    rig.cycles(1);
    assert_eq!(rig.sender.counters().removed_close_failed, 1);
    assert!(rig.proven(&end));
    assert_eq!(rig.resets(), []);
}

/// A queue stays in flight too long: its part is never told as closed, and the reset
/// that alone proves it is asked for, once. A removal with nothing in flight asks for
/// none.
#[test]
fn a_queue_that_does_not_close_asks_for_the_reset() {
    for doubt in [false, true] {
        let mut rig = if doubt {
            Rig::new(1, Doubt::Unknown)
        } else {
            Rig::settled(1)
        };
        rig.sender.close_in_flight = 1_000;
        let end = rig.end();
        rig.cycles(2);
        assert_eq!(rig.resets(), [], "{doubt}: a removal asks for none");
        rig.now += CLOSE_IN_FLIGHT_TIMEOUT;
        rig.cycles(1);
        assert_eq!(rig.sender.counters().removed_close_timeouts, 1);
        assert_eq!(rig.resets(), vec![EndpointId(1); usize::from(doubt)]);
        rig.sender.close_in_flight = 0;
        rig.cycles(3);
        assert_eq!(rig.resets(), [], "{doubt}: once");
        assert_eq!(rig.proven(&end), !doubt);
        rig.ended[0].reset(BackendEpoch::FIRST);
        assert!(rig.proven(&end), "{doubt}");
    }
}

/// The list of the entries in flight is full: the time of one that waits in the close
/// list runs there too.
#[test]
fn a_full_retry_list_keeps_no_end_waiting() {
    let mut rig = Rig::new(1, Doubt::Unknown);
    rig.sender.close_in_flight = u32::MAX;
    rig.cycles(1);
    let mut filler = None;
    rig.sender.publications[0].opened_resources(|opened| filler = Some(opened));
    let room = rig.sender.closing_again.capacity();
    let since = u64::MAX;
    rig.sender.closing_again = vec![(filler.unwrap(), since); room];
    let end = rig.end();
    rig.cycles(2);
    assert_eq!(rig.sender.closing.len(), 1, "no room to wait elsewhere");
    assert_eq!(rig.resets(), []);
    rig.now += CLOSE_IN_FLIGHT_TIMEOUT;
    rig.cycles(1);
    assert!(rig.sender.closing.is_empty());
    assert_eq!(rig.resets(), [EndpointId(1)]);
    assert!(!rig.proven(&end));
    rig.ended[0].gone();
    assert!(rig.proven(&end));
}

/// The sender agent stops before the queues have closed: what it told stays valid, and
/// only the endpoint can prove the rest. When it stopped before the end was told,
/// its last cell is not trusted either, and the endpoint has to be gone.
#[test]
fn an_agent_that_stops_leaves_the_proof_to_the_endpoint() {
    let mut rig = Rig::new(1, Doubt::Unknown);
    rig.sender.close_in_flight = 1;
    let end = rig.end();
    rig.cycles(1);
    let (ended, words) = (rig.ended[0].clone(), [Some(rig.ended[0].clone())]);
    drop(rig);
    assert!(!end.proven(|| Some(1), &words));
    ended.reset(BackendEpoch::FIRST);
    assert!(end.proven(|| Some(1), &words));

    let (untold, ended) = (SenderEnd::default(), EndedBefore::default());
    let words = [Some(ended.clone())];
    ended.reset(BackendEpoch::FIRST);
    assert!(!untold.proven(|| Some(0), &words), "nobody knows its epoch");
    ended.gone();
    assert!(untold.proven(|| Some(0), &words));
    assert!(
        !untold.proven(|| None, &words),
        "a cell that nobody can read"
    );
    assert!(
        !untold.proven(|| Some(0), &[Some(ended), None]),
        "every endpoint"
    );
    assert!(!untold.proven(|| Some(0), &[]));
}

/// Work in flight that no part names is never settled by a queue or a reset.
#[test]
fn work_without_a_part_is_not_proven() {
    let (end, ended) = (SenderEnd::default(), EndedBefore::default());
    end.tell([None; super::super::super::super::ended::PARTS], || ());
    ended.gone();
    let words = [Some(ended)];
    assert!(end.proven(|| Some(0), &words));
    assert!(!end.proven(|| Some(1), &words));
}

/// A control in doubt stays with the sender that ended, also when its queue is stuck and
/// when the next publication has the same alias: that one does not wait for it, and
/// its own does not hold the ended one back.
#[test]
fn a_control_in_doubt_stays_with_the_sender_that_ended() {
    for stuck in [false, true] {
        let mut rig = Rig::settled(1);
        rig.control_in_doubt(0);
        if stuck {
            rig.cycles(1);
            rig.now += CLOSE_IN_FLIGHT_TIMEOUT;
            rig.cycles(1);
        }
        let end = rig.end();
        rig.cycles(2);
        assert_eq!(rig.applied().1, 1);
        assert!(!rig.proven(&end), "{stuck}");
        assert_eq!(rig.routes(0).in_doubt(alias()), 0, "{stuck}");
        rig.routes(0).hold_closes = false;
        rig.cycles(1);
        // A stuck one is not tried again: it waits for the reset.
        assert_eq!(rig.proven(&end), !stuck);
        // The half goes back for the reset, and its queues with it: that proves nothing.
        let half = rig.halves.remove(0);
        rig.cycles(2);
        assert_eq!(rig.proven(&end), !stuck);
        drop(half);
        rig.ended[0].reset(BackendEpoch::FIRST);
        assert!(rig.proven(&end), "{stuck}");
    }
}
