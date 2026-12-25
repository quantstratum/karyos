// SPDX-License-Identifier: Apache-2.0

//! The order of the publications' first sends (karyos#1619).
//!
//! Publications of one endpoint share its send buffer. While that stays
//! full, each cycle has room for a few datagrams only, or for none, and the
//! first publication served takes it. So on each endpoint the first one
//! that submits DATA in a cycle goes behind all others for the next cycles.
//!
//! The turn ends with the send, not with the cycle: a publication that
//! found no room, or had nothing to send, stays where it is. A start that
//! moves by one place in every cycle would not be fair: with room in every
//! second cycle, the same one of two publications would find it each time,
//! and one behind an idle publication would get the turn of that one too.
//!
//! The turns are equal, not the bytes: how much a turn is worth is the room
//! that the socket has in that cycle, at most the publication's budget.
//!
//! A publication over several paths that is first on one of them goes
//! behind on all: it has one place, not one per path.
//!
//! The end of stream frames of removed publications do not take turns: a
//! lane sends one and then waits an interval, so none keeps another from
//! sending for long. They come after all first sends, though. While those of
//! other publications fill the buffer in every cycle, a removed one finds no
//! room for its frames, and once its linger is over it is given up
//! (`removals_undrained`) and its receivers end at their liveness timeout.
//! An order among the removed ones would not change that.

use super::super::EndpointId;
use super::super::data::FirstSends;

/// One publication's place.
#[derive(Debug, Clone, Copy)]
struct Turn {
    /// Its index in the sender's publications.
    index: usize,
    /// Whether it was the first to send on an endpoint this cycle.
    done: bool,
}

/// The order in which the sender serves its publications' first sends.
#[derive(Debug)]
pub(super) struct Turns {
    /// Every index of the publications once (allocated at creation).
    order: Vec<Turn>,
    /// The endpoints that took DATA this cycle (allocated at creation).
    taken: Vec<EndpointId>,
}

impl Turns {
    /// For at most `publications` publications and `endpoints` endpoints.
    pub(super) fn new(publications: usize, endpoints: usize) -> Self {
        Self {
            order: Vec::with_capacity(publications),
            taken: Vec::with_capacity(endpoints),
        }
    }

    /// Begins a cycle over `count` publications. Those added since the last
    /// one come last. A removal puts the last publication at the index of
    /// the removed one, whose place it takes over here too.
    pub(super) fn begin(&mut self, count: usize) {
        self.taken.clear();
        self.order.retain(|turn| turn.index < count);
        for index in self.order.len()..count {
            self.order.push(Turn { index, done: false });
        }
    }

    /// The publication to serve at `place`.
    pub(super) fn at(&self, place: usize) -> Option<usize> {
        self.order.get(place).map(|turn| turn.index)
    }

    /// Notes the endpoints on which the publication at `place` submitted
    /// DATA: where it was the first, its turn is over.
    pub(super) fn sent(&mut self, place: usize, endpoints: FirstSends) {
        for endpoint in endpoints.into_iter().flatten() {
            if self.taken.contains(&endpoint) {
                continue;
            }
            // Never past the capacity: the agent holds no more endpoints.
            if self.taken.len() < self.taken.capacity() {
                self.taken.push(endpoint);
            }
            if let Some(turn) = self.order.get_mut(place) {
                turn.done = true;
            }
        }
    }

    /// Ends the cycle: those whose turn is over go last, in their order.
    pub(super) fn end(&mut self) {
        if self.taken.is_empty() {
            return;
        }
        let mut place = 0usize;
        for _ in 0..self.order.len() {
            let Some(rest) = self.order.get_mut(place..) else {
                return;
            };
            match rest.first_mut() {
                Some(turn) if turn.done => {
                    turn.done = false;
                    rest.rotate_left(1);
                }
                _ => place = place.saturating_add(1),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `cycles` in which each endpoint has room for one publication;
    /// `on[index]` are the endpoints of publication `index`. Returns the
    /// sends of each.
    fn run(turns: &mut Turns, on: &[&[u32]], cycles: usize) -> Vec<usize> {
        let mut sent = vec![0; on.len()];
        let mut room: Vec<u32> = Vec::with_capacity(8);
        let ((), allocations) = karyos_sys::alloc_count::count_allocations(|| {
            for _ in 0..cycles {
                room.clear();
                turns.begin(on.len());
                for place in 0..on.len() {
                    let index = turns.at(place).unwrap();
                    let mut first = FirstSends::default();
                    for (slot, endpoint) in first.iter_mut().zip(on[index]) {
                        if !room.contains(endpoint) {
                            room.push(*endpoint);
                            *slot = Some(EndpointId(*endpoint));
                        }
                    }
                    sent[index] += usize::from(first.iter().any(Option::is_some));
                    turns.sent(place, first);
                }
                turns.end();
            }
        });
        assert_eq!(allocations, 0, "a cycle allocates nothing");
        sent
    }

    /// A publication of another endpoint in between changes no share.
    #[test]
    fn each_endpoint_has_its_own_turns() {
        let mut turns = Turns::new(8, 4);
        let sent = run(&mut turns, &[&[1], &[2], &[1], &[3], &[3], &[3]], 60);
        assert_eq!(sent, [30, 60, 30, 20, 20, 20]);
    }

    /// Two publications over the same two paths take turns, and one over
    /// both does not stop those on one of them.
    #[test]
    fn publications_over_two_paths_take_turns() {
        let mut turns = Turns::new(8, 4);
        assert_eq!(run(&mut turns, &[&[1, 2], &[1, 2]], 60), [30, 30]);
        let mut turns = Turns::new(8, 4);
        let sent = run(&mut turns, &[&[1, 2], &[1], &[2]], 60);
        assert!(sent.iter().all(|sent| *sent >= 20), "{sent:?}");
    }

    /// Where the room is enough for the first one and a part of the second,
    /// only the first one's turn is over: else the same would always be first.
    #[test]
    fn only_the_first_to_send_ends_its_turn() {
        let mut turns = Turns::new(8, 4);
        let mut first = FirstSends::default();
        first[0] = Some(EndpointId(1));
        for cycle in 0..6 {
            turns.begin(2);
            assert_eq!(turns.at(0), Some(cycle % 2));
            turns.sent(0, first);
            turns.sent(1, first);
            turns.end();
        }
    }

    /// Every publication is served once in each cycle, whatever was added
    /// or removed before it.
    #[test]
    fn the_order_holds_every_publication_once() {
        let mut turns = Turns::new(8, 4);
        for count in [3, 5, 2, 0, 1, 8, 7] {
            let on: Vec<&[u32]> = vec![&[1]; count];
            let _ = run(&mut turns, &on, 3);
            turns.begin(count);
            let mut seen: Vec<_> = (0..count).map(|place| turns.at(place).unwrap()).collect();
            assert_eq!(turns.at(count), None);
            seen.sort_unstable();
            assert_eq!(seen, (0..count).collect::<Vec<_>>());
        }
    }
}
