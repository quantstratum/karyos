// SPDX-License-Identifier: Apache-2.0

//! The order of the publications' first sends (karyos#1619).
//!
//! Publications of one endpoint share its send buffer. While that stays
//! full, each cycle has room for a few datagrams only, or for none, and the
//! first publication served takes it. So each publication counts, for each
//! endpoint it serves, how often others were the first there since its own
//! turn, and the one passed over most often is served first. On one endpoint
//! this is a rotation: the first one goes behind all others.
//!
//! The turn ends with the send, not with the cycle: a cycle without room
//! changes nothing. A start that moves by one place in every cycle would not
//! be fair: with room in every second cycle, the same one of two publications
//! would find it each time. One that was served before the first sender and
//! sent nothing had no use for the turn, so its count begins again: an idle
//! publication gives its turn to nobody.
//!
//! The turns are equal, not the bytes: how much a turn is worth is the room
//! that the socket has in that cycle, at most the publication's budget.
//!
//! A publication over several paths has one place for all of them, as it is
//! served over all at once, but a count for each: a turn on one path does not
//! end its claim on another. A place behind all others after any turn would
//! lose it a path for good, when another publication is always first there.
//! Between publications over the same endpoints the turns are equal. Between
//! others they can differ, as a claim on one path puts a publication first on
//! its other ones too: with `n` others on the one path, a publication on the
//! other path alone can get one turn in `n + 1`. But each one gets its turn.
//! The counts of a path on which nobody sends any more end after [`QUIET`]
//! cycles.
//!
//! A removed publication sends its end of stream frames in its turn, behind
//! its own first sends (karyos#1622), and one that is the first to leave ends
//! the turn as DATA does. So other publications that fill the buffer cannot
//! keep it from ending its stream, and many removals at once cannot keep the
//! others from sending: a turn of theirs is one frame per lane and
//! destination, and the next frame of a lane waits an interval.

use std::cmp::Reverse;

use karyos_io::lanes::routes::MAX_ROUTES;

use super::super::EndpointId;
use super::super::data::FirstSends;

/// The cycles with sends elsewhere after which an endpoint without any gives
/// nobody a claim: a path that is down must not put a publication ahead of
/// the others on its other paths.
const QUIET: u32 = 1024;

/// One publication's claim on one of its endpoints.
#[derive(Debug, Clone, Copy, Default)]
struct Claim {
    /// How often another one was the first to send there since its turn.
    passed: u32,
    /// The cycles since anyone sent there.
    quiet: u32,
}

/// One publication's place.
#[derive(Debug, Clone, Copy)]
struct Turn {
    /// Its index in the sender's publications.
    index: usize,
    /// Its claims, one per path.
    claims: [Claim; MAX_ROUTES],
    /// Whether it was the first to send on an endpoint this cycle.
    first: bool,
    /// The most often it was passed over on one of its endpoints, as of the
    /// last cycle with sends.
    passed: u32,
    /// Its place among those with the same claim.
    rank: usize,
}

/// The order in which the sender serves its publications' first sends.
#[derive(Debug)]
pub(super) struct Turns {
    /// Every index of the publications once (allocated at creation).
    order: Vec<Turn>,
    /// The endpoints that took DATA or an EOS this cycle, each with the place
    /// of the first one that sent there (allocated at creation).
    taken: Vec<(EndpointId, usize)>,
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
    /// the removed one, whose place and claims it takes over here too.
    pub(super) fn begin(&mut self, count: usize) {
        self.taken.clear();
        self.order.retain(|turn| turn.index < count);
        for index in self.order.len()..count {
            self.order.push(Turn {
                index,
                claims: [Claim::default(); MAX_ROUTES],
                first: false,
                passed: 0,
                rank: 0,
            });
        }
    }

    /// The publication to serve at `place`.
    pub(super) fn at(&self, place: usize) -> Option<usize> {
        self.order.get(place).map(|turn| turn.index)
    }

    /// Notes the endpoints on which the publication at `place` submitted
    /// DATA or an EOS: where it was the first, its turn is over.
    pub(super) fn sent(&mut self, place: usize, endpoints: FirstSends) {
        for endpoint in endpoints.into_iter().flatten() {
            if self.taken.iter().any(|(taken, _)| *taken == endpoint) {
                continue;
            }
            // Never past the capacity: the agent holds no more endpoints.
            if self.taken.len() < self.taken.capacity() {
                self.taken.push((endpoint, place));
            }
        }
    }

    /// Whether `endpoint` took DATA or an EOS in the cycle that ended last,
    /// or in this one until now.
    pub(super) fn took(&self, endpoint: EndpointId) -> bool {
        self.taken.iter().any(|(taken, _)| *taken == endpoint)
    }

    /// Ends the cycle: brings the claims up to date and orders by them.
    /// `serves` gives the endpoints of the publication at an index, one per
    /// path. Allocates nothing.
    pub(super) fn end(&mut self, serves: impl Fn(usize) -> FirstSends) {
        if self.taken.is_empty() {
            return;
        }
        let count = self.order.len();
        let mut front_sent = false;
        for (place, turn) in self.order.iter_mut().enumerate() {
            turn.passed = 0;
            for (claim, endpoint) in turn.claims.iter_mut().zip(serves(turn.index)) {
                let Some(endpoint) = endpoint else {
                    *claim = Claim::default();
                    continue;
                };
                let first = self.taken.iter().find(|(taken, _)| *taken == endpoint);
                *claim = match first {
                    // Passed over.
                    Some((_, first)) if *first < place => Claim {
                        passed: claim.passed.saturating_add(1),
                        quiet: 0,
                    },
                    // Its turn, or one it had no use for.
                    Some((_, first)) => {
                        turn.first |= *first == place;
                        Claim::default()
                    }
                    None if claim.quiet >= QUIET => Claim::default(),
                    None => Claim {
                        quiet: claim.quiet.saturating_add(1),
                        ..*claim
                    },
                };
                turn.passed = turn.passed.max(claim.passed);
            }
            // With the same claim, those that had a turn go last.
            let behind = if std::mem::take(&mut turn.first) {
                front_sent |= place == 0;
                count
            } else {
                0
            };
            turn.rank = place.saturating_add(behind);
        }
        // The sort alone gives the order. On one endpoint this leaves it
        // nothing to do, which it finds in one pass.
        if front_sent {
            self.order.rotate_left(1);
        }
        self.order
            .sort_unstable_by_key(|turn| (Reverse(turn.passed), turn.rank));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `cycles`, in which endpoint `e` has room for one publication
    /// where `room(index, e, cycle)` for the publication `index`; `on[index]`
    /// are its endpoints. Each has data all the time. Returns the sends of
    /// each, by endpoint in that order.
    fn run_with(
        turns: &mut Turns,
        on: &[&[u32]],
        cycles: usize,
        room: impl Fn(usize, u32, usize) -> bool,
    ) -> Vec<Vec<usize>> {
        let mut sent: Vec<_> = on.iter().map(|on| vec![0; on.len()]).collect();
        let mut taken: Vec<u32> = Vec::with_capacity(8);
        let ((), allocations) = karyos_sys::alloc_count::count_allocations(|| {
            for cycle in 0..cycles {
                taken.clear();
                turns.begin(on.len());
                for place in 0..on.len() {
                    let index = turns.at(place).unwrap();
                    let mut first = FirstSends::default();
                    for (path, endpoint) in on[index].iter().enumerate() {
                        if room(index, *endpoint, cycle) && !taken.contains(endpoint) {
                            taken.push(*endpoint);
                            first[path] = Some(EndpointId(*endpoint));
                            sent[index][path] += 1;
                        }
                    }
                    turns.sent(place, first);
                }
                turns.end(|index| serves(on[index]));
            }
        });
        assert_eq!(allocations, 0, "a cycle allocates nothing");
        sent
    }

    /// The paths over the endpoints `on`.
    fn serves(on: &[u32]) -> FirstSends {
        let mut paths = FirstSends::default();
        for (path, endpoint) in paths.iter_mut().zip(on) {
            *path = Some(EndpointId(*endpoint));
        }
        paths
    }

    /// [`run_with`] with room on every endpoint in every cycle.
    fn run(turns: &mut Turns, on: &[&[u32]], cycles: usize) -> Vec<Vec<usize>> {
        run_with(turns, on, cycles, |_, _, _| true)
    }

    /// A publication of another endpoint in between changes no share.
    #[test]
    fn each_endpoint_has_its_own_turns() {
        let mut turns = Turns::new(8, 4);
        let sent = run(&mut turns, &[&[1], &[2], &[1], &[3], &[3], &[3]], 60);
        assert_eq!(sent.concat(), [30, 60, 30, 20, 20, 20]);
    }

    /// Two publications over the same two paths take turns on both.
    #[test]
    fn publications_over_two_paths_take_turns() {
        let mut turns = Turns::new(8, 4);
        let sent = run(&mut turns, &[&[1, 2], &[1, 2]], 60);
        assert_eq!(sent.concat(), [30; 4]);
    }

    /// A publication over two paths gets its share of each, wherever it
    /// begins and whoever else sends on one of them, also where a path has
    /// room only in every second or third cycle.
    #[test]
    fn a_turn_on_one_path_takes_none_on_the_other() {
        let cases: [&[&[u32]]; 6] = [
            &[&[1], &[1, 2]],
            &[&[1, 2], &[1]],
            &[&[1], &[1, 2], &[2]],
            &[&[1], &[1], &[1], &[1, 2], &[2]],
            &[&[1], &[1, 2], &[2, 3], &[3, 1]],
            &[&[1, 2, 3], &[1], &[2], &[2], &[3]],
        ];
        for on in cases {
            for every in [[1, 1, 1], [2, 1, 1], [1, 2, 1], [3, 1, 2]] {
                let period = |endpoint: u32| every[usize::try_from(endpoint - 1).unwrap()];
                let sent = run_with(&mut Turns::new(8, 4), on, 1200, |_, endpoint, cycle| {
                    cycle % period(endpoint) == 0
                });
                for (paths, sent) in on.iter().zip(&sent) {
                    for (endpoint, sent) in paths.iter().zip(sent) {
                        let users = on.iter().filter(|on| on.contains(endpoint)).count();
                        let share = 1200 / period(*endpoint) / users;
                        assert!(*sent * 2 >= share, "{on:?} {every:?}: {sent} of {share}");
                    }
                }
            }
        }
    }

    /// A path that is down puts nobody ahead of the others for long.
    #[test]
    fn a_path_that_is_down_gives_no_turns_on_another() {
        let on: [&[u32]; 5] = [&[1], &[1], &[1], &[1, 2], &[2]];
        for up in 90..96 {
            let mut turns = Turns::new(8, 4);
            let quiet = usize::try_from(QUIET).unwrap();
            let _ = run_with(&mut turns, &on, up + quiet + 8, |_, endpoint, cycle| {
                endpoint == 2 || cycle < up
            });
            let sent = run_with(&mut turns, &on, 100, |_, endpoint, _| endpoint == 2);
            assert_eq!((sent[3][1], sent[4][0]), (50, 50));
        }
    }

    /// A path that a publication has no use for does not keep it ahead of
    /// the others on its other one, and nor do the claims of a removed
    /// publication whose place it took over.
    #[test]
    fn only_a_path_in_use_gives_a_claim() {
        let on: [&[u32]; 5] = [&[1], &[1], &[1], &[1, 2], &[2]];
        let unused = |index, endpoint, _| (index, endpoint) != (3, 1);
        let sent = run_with(&mut Turns::new(8, 4), &on, 600, unused);
        assert!(sent[4][0] >= 150, "{sent:?}");

        for before in 90..96 {
            let mut turns = Turns::new(8, 4);
            let _ = run(&mut turns, &[&[1], &[1], &[1], &[2, 1], &[2]], before);
            let sent = run(&mut turns, &[&[1], &[1], &[1], &[2], &[2]], 100);
            assert!(sent[3][0].abs_diff(50) <= 1, "{sent:?}");
        }
    }

    /// Where the room is enough for the first one and a part of the second,
    /// only the first one's turn is over: else the same would always be first.
    #[test]
    fn only_the_first_to_send_ends_its_turn() {
        let mut turns = Turns::new(8, 4);
        for cycle in 0..6 {
            turns.begin(2);
            assert_eq!(turns.at(0), Some(cycle % 2));
            turns.sent(0, serves(&[1]));
            turns.sent(1, serves(&[1]));
            turns.end(|_| serves(&[1]));
        }
    }

    /// The claim on the endpoint where it waited longest counts, not all of
    /// them together: else more paths would give more turns.
    #[test]
    fn the_largest_claim_counts_and_not_the_sum() {
        let on: [&[u32]; 3] = [&[1, 2], &[1], &[3]];
        let mut turns = Turns::new(8, 4);
        turns.begin(3);
        for (turn, passed) in turns.order.iter_mut().zip([[2, 2], [3, 0], [0, 0]]) {
            for (claim, passed) in turn.claims.iter_mut().zip(passed) {
                claim.passed = passed;
            }
        }
        turns.sent(2, serves(&[3]));
        turns.end(|index| serves(on[index]));
        let order = [0, 1, 2].map(|place| turns.at(place).unwrap());
        assert_eq!(order, [1, 0, 2]);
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
