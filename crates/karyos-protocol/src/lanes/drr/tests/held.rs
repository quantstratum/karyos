// SPDX-License-Identifier: Apache-2.0

//! Lanes that share a rate: the turn of the lane that waits for its tokens
//! (karyos#1644; `quantstratum-docs: karyos/design/aggregate-lanes.md`, "Lanes
//! that the rate holds").

use super::*;

/// Lanes whose heads, of a charge and a cost each, one bucket pays for.
#[derive(Debug, Clone, Default)]
struct Rated {
    queues: [VecDeque<(u64, u64)>; MAX_LANES],
    closed: [bool; MAX_LANES],
    /// The backend has no room for these.
    blocked: [bool; MAX_LANES],
    /// The heads whose cost is paid, by lane.
    paid: [bool; MAX_LANES],
    /// The rate denies the next flush of these, whatever the probe said.
    denied: [bool; MAX_LANES],
    tokens: u64,
    probes: Vec<usize>,
    log: Vec<(usize, u64)>,
}

impl Rated {
    fn with(tokens: u64, queues: &[&[(u64, u64)]]) -> Self {
        let mut rated = Self {
            tokens,
            ..Self::default()
        };
        for (queue, heads) in rated.queues.iter_mut().zip(queues) {
            queue.extend(heads.iter().copied());
        }
        rated
    }

    /// The lanes served since the last call of this.
    fn served(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.log)
            .into_iter()
            .map(|(lane, _)| lane)
            .collect()
    }
}

impl LaneSource for Rated {
    fn probe(&mut self, lane: usize) -> Probe {
        self.probes.push(lane);
        match self.queues[lane].front() {
            Some(_) if self.closed[lane] => Probe::Ineligible,
            Some(&(charge, 0)) => Probe::Eligible { charge },
            Some(&(charge, _)) if self.paid[lane] => Probe::Eligible { charge },
            Some(&(charge, cost)) if cost <= self.tokens => Probe::Payable { charge },
            Some(&(charge, _)) => Probe::Held { charge },
            None => Probe::Ineligible,
        }
    }

    fn serve(&mut self, lane: usize) -> Service {
        if std::mem::take(&mut self.denied[lane]) {
            return Service::Held;
        }
        let (charge, cost) = self.queues[lane].front().copied().unwrap();
        if !std::mem::replace(&mut self.paid[lane], true) {
            self.tokens = self.tokens.checked_sub(cost).unwrap();
        }
        if self.blocked[lane] {
            return Service::Backpressure;
        }
        self.queues[lane].pop_front();
        self.paid[lane] = false;
        self.log.push((lane, charge));
        Service::Served
    }

    fn next_charge(&self, lane: usize) -> Option<u64> {
        self.queues[lane].front().map(|(charge, _)| *charge)
    }
}

fn work(work: u32) -> Budget {
    Budget {
        work,
        bytes: u64::MAX,
    }
}

/// A held lane is suspended: it is credited once however often it is asked,
/// and keeps its deficit and its visit, while a lane whose heads take no
/// tokens goes on.
#[test]
fn a_held_lane_keeps_its_visit_and_gets_no_second_quantum() {
    let mut drr = drr(&[100, 100], 100);
    let mut rated = Rated::with(0, &[&[(40, 1), (40, 1)], &[(100, 0); 5]]);
    let mut credits = 0;
    for _ in 0..5 {
        let report = drr.run(work(3), &mut rated);
        credits += report.lanes[0].credits;
        assert_eq!(report.lanes[0].forfeited, 0);
        assert_eq!(drr.waiting(), Some(0));
        assert_eq!(drr.deficit(0), Some(100));
        assert!(drr.is_credited(0));
    }
    assert_eq!(credits, 1);
    assert_eq!(rated.served(), [1; 5], "its heads take no tokens");
    // Both frames fit the one quantum.
    rated.tokens = 2;
    while drr.cursor() != 0 {
        let _ = drr.run(work(1), &mut rated);
    }
    let report = drr.run(work(1), &mut rated);
    assert_eq!(report.lanes[0].credits, 0);
    assert_eq!(rated.served(), [0]);
    assert_eq!(drr.waiting(), None, "its head is paid");
    let report = drr.run(work(1), &mut rated);
    assert_eq!(report.lanes[0].credits, 0);
    assert_eq!(rated.served(), [0]);
}

/// While a lane waits, no other lane takes a token, though the bucket could
/// pay for its head; without the rule the cheap lane takes each one and the
/// dear one never goes.
#[test]
fn no_other_lane_takes_tokens_while_one_waits() {
    let run = |faults: Faults| {
        let mut drr = drr(&[100, 100], 100);
        drr.faults = faults;
        let mut rated = Rated::with(0, &[&[(100, 1); 40], &[(100, 4); 40]]);
        for _ in 0..40 {
            rated.tokens = (rated.tokens + 1).min(4);
            let _ = drr.run(ALL, &mut rated);
        }
        rated.served()
    };
    let served = run(Faults::default());
    assert_eq!(served, [0, 1].repeat(8));
    let without = run(Faults {
        pass_the_wait: true,
        ..Faults::default()
    });
    assert_eq!(without, [0; 40], "the control");
}

/// The wait ends with the visit of its lane, whatever ends that, and no lane
/// is promoted: the call goes on, and the next lane in order whose head the
/// bucket can pay for is served.
#[test]
fn the_wait_ends_with_the_visit_of_its_lane() {
    type End = fn(&mut Rated);
    let closes: End = |rated| rated.closed[1] = true;
    let empties: End = |rated| rated.queues[1].clear();
    // The control path gave the lane a new queue, whose head is above the
    // deficit that the visit has left.
    let reopens: End = |rated| rated.queues[1] = VecDeque::from([(100, 4)]);
    let ends = [
        (closes, 0, None),
        (empties, 0, None),
        (reopens, 60, Some(1)),
    ];
    for (end, deficit, waits) in ends {
        // Lane 1 serves one frame of its visit and waits for the second.
        let mut drr = drr(&[100, 100, 100], 100);
        let mut rated = Rated::with(1, &[&[], &[(40, 1), (40, 4)], &[(100, 1); 9]]);
        let _ = drr.run(ALL, &mut rated);
        assert_eq!(rated.served(), [1]);
        rated.queues[0].extend([(100, 1); 9]);
        rated.tokens = 2;
        let _ = drr.run(ALL, &mut rated);
        assert_eq!(rated.served(), [0; 0], "both others are held");
        assert_eq!((drr.waiting(), drr.deficit(1)), (Some(1), Some(60)));
        end(&mut rated);
        let _ = drr.run(ALL, &mut rated);
        assert_eq!(rated.served(), [2, 0], "the lane after it is next");
        assert_eq!(drr.deficit(1).unwrap() % 100, deficit);
        // At its next turn the reopened lane waits again, with a new quantum.
        let waiting = drr.waiting();
        assert_eq!(waiting, waits.or(Some(2)));
    }
}

/// A backend without room ends the visit of the lane that waited, and with it
/// the wait; its head is paid and takes no more tokens.
#[test]
fn backpressure_ends_the_wait() {
    let mut drr = drr(&[100, 100], 100);
    let mut rated = Rated::with(0, &[&[(100, 2)], &[(100, 1); 2]]);
    let _ = drr.run(ALL, &mut rated);
    assert_eq!(drr.waiting(), Some(0));
    rated.blocked[0] = true;
    rated.tokens = 3;
    let report = drr.run(ALL, &mut rated);
    assert_eq!(report.stop, Stop::Backpressure { lane: 0 });
    assert_eq!(drr.waiting(), None);
    let _ = drr.run(work(1), &mut rated);
    assert_eq!(rated.served(), [1]);
}

/// The call stops when as many probes in a row as there are lanes found
/// theirs held or ineligible. The probe that ends a wait starts the count
/// again: as the first of it if it found the lane ineligible, at zero if the
/// head is above the deficit.
#[test]
fn a_probe_that_ends_a_wait_starts_the_count_again() {
    let mut drr = drr(&[100, 100, 100], 100);
    let mut rated = Rated::with(1, &[&[], &[(40, 1), (40, 5)], &[(100, 5); 2]]);
    let _ = drr.run(ALL, &mut rated);
    // Lane 0 empty, lane 1 served, then held; 2 held, 0 empty, and the end.
    assert_eq!(std::mem::take(&mut rated.probes), [0, 1, 1, 2, 0]);
    // The cursor is on lane 1, whose wait goes on: one pass.
    let report = drr.run(ALL, &mut rated);
    assert_eq!(report.stop, Stop::Idle);
    assert_eq!(std::mem::take(&mut rated.probes), [1, 2, 0]);
    let mut larger = (drr.clone(), rated.clone());
    // Its new head is above the deficit: a whole pass after that probe.
    // Started two lanes before it, so that the count was not at zero.
    larger.0.cursor = 2;
    larger.1.queues[1] = VecDeque::from([(100, 5)]);
    assert_eq!(larger.0.run(ALL, &mut larger.1).stop, Stop::Idle);
    assert_eq!(larger.1.probes, [2, 0, 1, 2, 0, 1]);
    assert_eq!(larger.0.waiting(), Some(2));
    // The lane closes: that probe is the first of the new count.
    drr.cursor = 2;
    rated.closed[1] = true;
    assert_eq!(drr.run(ALL, &mut rated).stop, Stop::Idle);
    assert_eq!(rated.probes, [2, 0, 1, 2, 0]);
    assert_eq!(drr.waiting(), Some(2));
}

/// The rate may deny a head at its flush that the probe let through. The lane
/// keeps its visit, and waits only if no other lane does.
#[test]
fn a_denial_for_the_rate_at_the_flush_holds_the_lane() {
    for other_waits in [false, true] {
        let mut drr = drr(&[100, 100], 100);
        let first: &[(u64, u64)] = if other_waits { &[(100, 9)] } else { &[] };
        let mut rated = Rated::with(1, &[first, &[(100, 0)]]);
        rated.denied[1] = true;
        let report = drr.run(work(2), &mut rated);
        assert_eq!(report.lanes[1].forfeited, 0);
        assert_eq!(report.lanes[1].failed, 0, "not a failed attempt");
        assert!(drr.is_credited(1));
        assert_eq!(drr.deficit(1), Some(100));
        assert_eq!(drr.cursor(), 0);
        assert_eq!(drr.waiting(), Some(usize::from(!other_waits)));
    }
}

/// A visit whose next head is above its deficit ends with the frame before it,
/// though the work or the bytes of the call end there too.
#[test]
fn a_visit_ends_before_the_call_budget_is_asked() {
    for budget in [work(1), Budget { work: 9, bytes: 60 }] {
        let mut drr = drr(&[100, 100], 100);
        let mut rated = Rated::with(9, &[&[(60, 1), (60, 1)], &[(100, 1)]]);
        let _ = drr.run(budget, &mut rated);
        assert_eq!(rated.served(), [0]);
        assert_eq!((drr.cursor(), drr.deficit(0)), (1, Some(40)));
        assert!(!drr.is_credited(0));
        // One that fits keeps the visit.
        let mut drr = super::drr(&[100, 100], 100);
        let mut rated = Rated::with(9, &[&[(60, 1), (40, 1)], &[(100, 1)]]);
        let _ = drr.run(budget, &mut rated);
        assert_eq!((drr.cursor(), drr.deficit(0)), (0, Some(40)));
        assert!(drr.is_credited(0));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Lanes that are always busy, whatever their charges, costs and quanta:
    /// the order served is the same under any split of the work into calls;
    /// credits are conserved, nothing is forfeited, and over `k` completed
    /// visits each lane is served at least `k * Q - F_max`. A lane waits no
    /// longer than one visit of each other lane and its own tokens take, so
    /// all of them go on.
    #[test]
    fn held_lanes_share_by_their_quanta(
        lanes in prop::collection::vec(
            (0u64..200, prop::collection::vec((1u64..=100, 1u64..=4), 1..5)),
            2..=MAX_LANES,
        ),
        split in 1u32..6,
    ) {
        const F_MAX: u64 = 100;
        let quanta: Vec<u64> = lanes.iter().map(|(more, _)| F_MAX + more).collect();
        let run = |split: Option<u32>| {
            let mut drr = drr(&quanta, F_MAX);
            let mut rated = Rated::default();
            let mut totals = Totals::default();
            let mut next = [0usize; MAX_LANES];
            for _ in 0..1_500 {
                rated.tokens = (rated.tokens + 1).min(4);
                // Enough calls for all that four tokens can pay for.
                let calls = if split.is_some() { 40 } else { 1 };
                for _ in 0..calls {
                    for (lane, (_, heads)) in lanes.iter().enumerate() {
                        while rated.queues[lane].len() < 5 {
                            rated.queues[lane].push_back(heads[next[lane] % heads.len()]);
                            next[lane] += 1;
                        }
                    }
                    totals.add(&drr.run(split.map_or(ALL, work), &mut rated));
                }
            }
            (drr, totals, rated.served())
        };
        let (drr, totals, order) = run(None);
        prop_assert!(conserved(&drr, &totals));
        for (lane, quantum) in quanta.iter().enumerate() {
            prop_assert_eq!(totals.forfeited[lane], 0);
            let completed = totals.credits[lane] - u64::from(drr.is_credited(lane));
            prop_assert!(completed > 0, "lane {} starved", lane);
            prop_assert!(totals.served[lane] + F_MAX >= completed * quantum);
        }
        // Every lane completed as many visits as any other, but one.
        let visits = &totals.credits[..quanta.len()];
        let (least, most) = (visits.iter().min(), visits.iter().max());
        prop_assert!(most.unwrap() - least.unwrap() <= 1, "{:?}", visits);
        let (_, _, split_order) = run(Some(split));
        prop_assert_eq!(order, split_order);
    }
}
