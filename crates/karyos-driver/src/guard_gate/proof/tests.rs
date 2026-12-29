// SPDX-License-Identifier: Apache-2.0

//! The proof of a lane against a model that keeps every frame, datagram and
//! membership (ADR-0151, section 3 and "Validation").

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::BTreeSet;

use karyos_io::backend::{BackendEpoch, InstanceId, SubmissionId};

use super::*;

/// A frame here.
const F: u64 = 64;
const SEATS: usize = 3;

fn bounds(first: u64, last: u64) -> Option<Bounds> {
    Some(Bounds {
        first: first * F,
        last: last * F,
    })
}

/// The frames `from` to `to`, whose boundaries are `marks`.
fn run(from: u64, to: u64, marks: Option<Bounds>) -> Run {
    Run {
        from: from * F,
        to: to * F,
        bounds: marks,
    }
}

/// A run of whole messages.
fn whole(from: u64, to: u64) -> Run {
    run(from, to, bounds(from, to))
}

fn head(run: Run, own: bool, id: u64) -> Head {
    Head {
        head: GateHead {
            token: SenderToken::new(id),
            length: run.to - run.from,
            messages: 0,
            start: run.from,
            end: run.to,
        },
        ticket: TxTicket::new(SubmissionId::new(
            InstanceId::FIRST,
            BackendEpoch::FIRST,
            0,
            id.try_into().unwrap(),
        )),
        exposed: false,
        bounds: run.bounds,
        own,
    }
}

#[test]
fn a_run_joins_what_it_touches_and_never_crosses_a_gap() {
    let mut runs = Runs::new();
    let _ = runs.add(run(0, 1, bounds(0, 0)));
    let _ = runs.add(run(2, 3, bounds(3, 3)));
    assert_eq!(runs.0, [run(0, 1, bounds(0, 0)), run(2, 3, bounds(3, 3))]);
    // The middle frame has no boundary; it closes the gap.
    assert_eq!(runs.add(run(1, 2, None)), run(0, 3, bounds(0, 3)));
    assert_eq!(runs.0, [run(0, 3, bounds(0, 3))]);
    // What overlaps is counted once, also over two runs.
    let _ = runs.add(whole(5, 7));
    assert_eq!(runs.add(whole(2, 6)), whole(0, 7));
    assert_eq!(runs.0.len(), 1);
    assert!(runs.at(7 * F).is_none() && runs.at(7 * F - 1).is_some());
}

/// A full set forgets its lowest run and never joins two that do not touch.
#[test]
fn a_full_set_forgets_its_lowest_run() {
    let mut runs = Runs::new();
    let count = u64::try_from(RUNS).unwrap();
    for at in 1..=count {
        let _ = runs.add(whole(4 * at, 4 * at + 1));
    }
    let lowest = whole(1, 2);
    assert_eq!(runs.add(lowest), lowest);
    assert!(runs.at(F).is_none(), "itself the lowest");
    let _ = runs.add(whole(4 * count + 4, 4 * count + 5));
    assert_eq!(runs.0.len(), RUNS);
    assert_eq!(runs.0.capacity(), RUNS);
    assert_eq!(runs.0[0], whole(8, 9));
    for pair in runs.0.windows(2) {
        assert!(pair[0].to < pair[1].from);
    }
    // One that touches others needs no room.
    let _ = runs.add(whole(9, 12));
    assert_eq!((runs.0.len(), runs.0[0]), (RUNS - 1, whole(8, 13)));
}

/// More gaps than a set can keep: some proofs are lost and give `Unknown`, and
/// the lane goes on.
#[test]
fn a_full_set_gives_unknown_and_never_a_proof() {
    let mut proof = LaneProof::new(1);
    proof.member(0, true);
    let rings = [VecDeque::new()];
    let messages = 4 * u64::try_from(RUNS).unwrap();
    // The first message stays open: its catch-up waits.
    proof.catching_up(0, Some((0, F)));
    for at in 0..messages {
        proof.read(whole(at, at + 1));
        proof.read_done();
        if at % 2 == 1 {
            proof.prove(0, whole(at, at + 1));
        }
    }
    assert_eq!(proof.decide(&rings, Phase::Open, 0), (0, 0));
    proof.catching_up(0, None);
    let (decided, unknown) = proof.decide(&rings, Phase::Open, 0);
    assert_eq!(decided, messages * F);
    // The last message is odd and proven; the one before is a hole.
    assert_eq!(unknown, (messages - 1) * F);
}

/// The set of the lane can forget a message that its membership still knows. It is
/// a hole then: nothing of it is to come.
#[test]
fn a_message_that_only_the_lane_forgot_holds_nothing_back() {
    let mut proof = LaneProof::new(2);
    proof.member(0, true);
    proof.member(1, true);
    let rings = [VecDeque::new(), VecDeque::new()];
    let last = 2 * u64::try_from(RUNS).unwrap() + 1;
    for at in 0..=last {
        proof.read(whole(at, at + 1));
        proof.read_done();
    }
    // The first message stays open meanwhile.
    proof.catching_up(1, Some((0, F)));
    proof.prove(1, whole(1, 2));
    for at in (3..=last).step_by(2) {
        proof.prove(0, whole(at, at + 1));
    }
    assert_eq!(proof.decide(&rings, Phase::Open, 0), (0, 0));
    assert_eq!(
        (proof.last_run(1), proof.whole.0[0].from),
        (Some((F, 2 * F)), 3 * F)
    );
    proof.catching_up(1, None);
    assert_eq!(
        proof.decide(&rings, Phase::Open, 0),
        ((last + 1) * F, last * F)
    );
}

/// Once the lane aborts, a datagram that is only staged is not to come. One that
/// was exposed can still be reported, until nothing is any more.
#[test]
fn an_end_waits_only_for_what_was_exposed() {
    let mut proof = LaneProof::new(2);
    proof.member(0, true);
    proof.member(1, true);
    let first = run(0, 1, bounds(0, 0));
    let rest = run(1, 2, bounds(2, 2));
    for read in [first, rest, whole(2, 3)] {
        proof.read(read);
        proof.read_done();
    }
    proof.prove(0, first);
    proof.prove(1, whole(2, 3));
    let mut rings = [VecDeque::from([head(rest, true, 1)]), VecDeque::new()];
    let open = (0, 0);
    assert_eq!(proof.decide(&rings, Phase::Open, 3 * F), open);
    rings[0][0].exposed = true;
    assert_eq!(proof.decide(&rings, Phase::Ending, 3 * F), open);
    rings[0][0].exposed = false;
    assert_eq!(proof.decide(&rings, Phase::Ending, 3 * F), (3 * F, 2 * F));
}

/// What the model knows of one membership.
#[derive(Default)]
struct Member {
    proven: BTreeSet<u64>,
}

struct World {
    proof: LaneProof,
    rings: Vec<VecDeque<Head>>,
    /// Where each message ends, in frames.
    ends: Vec<u64>,
    members: Vec<Option<Member>>,
    catch_up: Vec<Option<(u64, u64)>>,
    has_read: Vec<bool>,
    reading: Option<(u64, u64)>,
    /// The next frame to read, and the end of those that were.
    cursor: u64,
    read_hi: u64,
    again: Option<(u64, u64)>,
    /// Frames that may have left to anybody, and the highest end told.
    left: BTreeSet<u64>,
    left_hi: u64,
    phase: Phase,
    /// Messages that a membership had whole, and the decided ones.
    had: BTreeSet<usize>,
    decided: usize,
    unknown: u64,
    next_id: u64,
    random: u64,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut world = Self {
            proof: LaneProof::new(SEATS),
            rings: (0..SEATS).map(|_| VecDeque::new()).collect(),
            ends: Vec::new(),
            members: (0..SEATS).map(|_| None).collect(),
            catch_up: vec![None; SEATS],
            has_read: vec![false; SEATS],
            reading: None,
            cursor: 0,
            read_hi: 0,
            again: None,
            left: BTreeSet::new(),
            left_hi: 0,
            phase: Phase::Open,
            had: BTreeSet::new(),
            decided: 0,
            unknown: 0,
            next_id: 1,
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
        };
        let mut end = 0;
        for _ in 0..60 {
            end += 1 + world.below(4);
            world.ends.push(end);
        }
        world
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % bound
    }

    fn seat(&mut self) -> usize {
        usize::try_from(self.below(3)).unwrap()
    }

    fn message(&self, at: usize) -> std::ops::Range<u64> {
        at.checked_sub(1).map_or(0, |before| self.ends[before])..self.ends[at]
    }

    /// The frames `from` to `to` with their boundaries.
    fn run(&self, from: u64, to: u64) -> Run {
        let marks = || {
            std::iter::once(0)
                .chain(self.ends.iter().copied())
                .filter(|at| (from..=to).contains(at))
        };
        let marks = marks().next().zip(marks().next_back());
        run(
            from,
            to,
            marks.and_then(|(first, last)| bounds(first, last)),
        )
    }

    /// `from` to `to` left for `seat`'s membership: provably, or perhaps.
    fn left(&mut self, seat: usize, (from, to): (u64, u64), own: bool, proven: bool) {
        self.left.extend(from..to);
        self.left_hi = self.left_hi.max(to);
        if !(own && proven) {
            return;
        }
        let run = self.run(from, to);
        self.proof.prove(seat, run);
        if let Some(member) = &mut self.members[seat] {
            member.proven.extend(from..to);
            for at in 0..self.ends.len() {
                let start = at.checked_sub(1).map_or(0, |before| self.ends[before]);
                if (start..self.ends[at]).all(|frame| member.proven.contains(&frame)) {
                    let _ = self.had.insert(at);
                }
            }
        }
    }

    /// One random step. `simple`: no catch-up and no second read.
    fn step(&mut self, simple: bool) {
        let seat = self.seat();
        let open = self.phase == Phase::Open;
        match self.below(if simple { 20 } else { 26 }) {
            0..=4 if open && self.reading.is_none() => {
                let from = self.cursor;
                let to = from + 1 + self.below(3);
                if to > *self.ends.last().unwrap() {
                    return;
                }
                self.proof.read(self.run(from, to));
                self.reading = Some((from, to));
                self.cursor = to;
                self.read_hi = self.read_hi.max(to);
                self.again = self
                    .again
                    .filter(|(_, until)| to < *until)
                    .map(|(_, until)| (to, until));
                self.has_read.fill(false);
            }
            5..=9 => {
                if let Some((from, to)) = self.reading.filter(|_| !self.has_read[seat]) {
                    let own = self.proof.has_member(seat);
                    assert_eq!(own, self.members[seat].is_some());
                    let staged = Run {
                        bounds: self.proof.staged(seat),
                        ..run(from, to, None)
                    };
                    assert_eq!(staged, self.run(from, to));
                    self.has_read[seat] = true;
                    self.rings[seat].push_back(head(staged, own, self.next_id));
                    self.next_id += 1;
                }
            }
            10 | 11 => {
                self.proof.read_done();
                self.reading = None;
            }
            12 => {
                if let Some(head) = self.rings[seat].iter_mut().find(|head| !head.exposed)
                    && open
                {
                    head.exposed = true;
                }
            }
            13..=17 => {
                let how = self.below(8);
                if let Some(head) = self.rings[seat].front().copied()
                    && (open || head.exposed || how == 0)
                {
                    let _ = self.rings[seat].pop_front();
                    // Returned or dropped, unless it was exposed or it is now.
                    if how > 0 {
                        let range = (head.head.start / F, head.head.end / F);
                        self.left(seat, range, head.own, how > 1);
                    }
                }
            }
            18 if self.below(3) == 0 => {
                for head in &mut self.rings[seat] {
                    head.own = false;
                }
                self.proof.member(seat, false);
                self.members[seat] = None;
                if self.below(4) > 0 {
                    self.proof.member(seat, true);
                    self.members[seat] = Some(Member::default());
                }
            }
            // The destination is removed.
            19 if self.below(3) == 0 => {
                for head in std::mem::take(&mut self.rings[seat]) {
                    if head.exposed {
                        self.left(seat, (head.head.start / F, head.head.end / F), false, false);
                    }
                }
                self.proof.leave(seat);
                self.members[seat] = None;
                self.catch_up[seat] = None;
            }
            20 if open && self.read_hi > 0 => {
                let from = self.below(self.read_hi);
                self.catch_up[seat] = Some((from, self.read_hi));
                self.tell(seat);
            }
            // A datagram of it, or one that was asked for.
            21..=24 if open && self.read_hi > 0 => {
                let caught = self.catch_up[seat];
                let from = caught.map_or_else(|| self.below(self.read_hi), |(from, _)| from);
                let to = caught.map_or(self.read_hi, |(_, to)| to);
                let to = to.min(from + 1 + self.below(3));
                let how = self.below(6);
                if how > 0 {
                    let own = self.members[seat].is_some();
                    self.left(seat, (from, to), own, how > 1);
                }
                self.catch_up[seat] = caught.map(|(_, until)| (to, until));
                self.catch_up[seat] = self.catch_up[seat].filter(|(from, to)| from < to);
                self.tell(seat);
            }
            // A reset, after which the lane reads again.
            25 if open && self.below(4) == 0 => {
                for seat in 0..SEATS {
                    for head in std::mem::take(&mut self.rings[seat]) {
                        if head.exposed {
                            self.left(seat, (head.head.start / F, head.head.end / F), false, false);
                        }
                    }
                }
                self.reading = None;
                self.proof.read_done();
                self.proof.reads_again();
                self.cursor = self.below(self.read_hi + 1);
                self.again = (self.cursor < self.read_hi).then_some((self.cursor, self.read_hi));
            }
            _ => {}
        }
    }

    fn tell(&mut self, seat: usize) {
        let range = self.catch_up[seat].map(|(from, to)| (from * F, to * F));
        self.proof.catching_up(seat, range);
    }

    /// Whether `frame` can still come to the membership at `seat`.
    fn comes(&self, seat: usize, frame: u64) -> bool {
        let open = self.phase == Phase::Open;
        let has = |range: Option<(u64, u64)>| {
            open && range.is_some_and(|(from, to)| (from..to).contains(&frame))
        };
        has(self.catch_up[seat])
            || has(self.again)
            || has(self.reading.filter(|_| !self.has_read[seat]))
            || self.rings[seat].iter().any(|head| {
                let at = frame * F;
                let can = open || (head.exposed && self.phase == Phase::Ending);
                head.own && can && head.head.start <= at && at < head.head.end
            })
    }

    /// Decides by the model, then by the proof, and compares.
    fn compare(&mut self, simple: bool) {
        while self.decided < self.ends.len() {
            let message = self.message(self.decided);
            if !self.had.contains(&self.decided) {
                let read = message.end <= self.read_hi;
                let open = (0..SEATS).any(|seat| {
                    self.members[seat].as_ref().is_some_and(|member| {
                        message
                            .clone()
                            .all(|at| member.proven.contains(&at) || self.comes(seat, at))
                    })
                });
                let ended = self.phase != Phase::Open;
                if open || (!read && !ended) || (ended && message.end > self.left_hi) {
                    break;
                }
                self.unknown = message.end;
            }
            self.decided += 1;
        }
        let left_hi = self.left_hi * F;
        let (decided, unknown) = self.proof.decide(&self.rings, self.phase, left_hi);
        for at in 0..self.ends.len() {
            let message = self.message(at);
            let (start, end) = (message.start * F, message.end * F);
            if end <= decided {
                assert!(at < self.decided, "message {at} was decided too early");
                if start >= unknown {
                    assert!(self.had.contains(&at), "message {at} has no proof");
                }
            } else if self.phase == Phase::Over && end > left_hi {
                // `Aborted`.
                assert!(!self.left.contains(&(message.end - 1)), "{at} left");
            }
            // The final word decides what is above: `Unknown` or `Aborted`.
            if simple && self.phase == Phase::Over {
                let unknown_by = |end_of: u64, holes: u64, above: bool| {
                    if above {
                        end <= left_hi
                    } else {
                        start < holes && end_of >= end
                    }
                };
                let own = unknown_by(decided, unknown, end > decided);
                let model = unknown_by(end, self.unknown * F, at >= self.decided);
                // A hole that the final word tells hides no proof below it.
                assert!(!own || model, "message {at} is not unknown");
                assert!(own || !model || self.had.contains(&at), "message {at}");
            }
        }
        assert!(unknown <= self.unknown * F, "a hole that is none");
        if simple && self.phase == Phase::Open {
            let count = self.ends.iter().filter(|end| **end * F <= decided).count();
            assert_eq!((count, unknown), (self.decided, self.unknown * F));
        }
    }
}

/// Random histories of joins, ends, gaps, repairs, removals and resets, with the
/// lane ended at some point. Without catch-ups the proof decides as the model does,
/// message by message. With them it can wait longer. It never invents a proof.
#[test]
fn a_random_history_never_invents_a_proof() {
    let (mut had, mut unknown, mut aborted) = (0, 0, 0);
    for seed in 1..=3_000 {
        let simple = seed % 2 == 0;
        let mut world = World::new(seed);
        for seat in 0..SEATS {
            world.proof.member(seat, true);
            world.members[seat] = Some(Member::default());
        }
        let steps = 40 + world.below(400);
        for step in 0..steps {
            if step == steps - 20 && world.below(2) == 0 {
                world.phase = Phase::Ending;
                world.proof.read_done();
                world.reading = None;
            }
            world.step(simple);
            // Not after each step: the frontier is published once a cycle.
            if world.below(3) > 0 {
                world.compare(simple);
            }
        }
        if world.phase == Phase::Ending {
            world.phase = Phase::Over;
            for seat in 0..SEATS {
                for head in std::mem::take(&mut world.rings[seat]) {
                    if head.exposed {
                        let range = (head.head.start / F, head.head.end / F);
                        world.left(seat, range, false, false);
                    }
                }
            }
        }
        world.compare(simple);
        had += world.had.len();
        unknown += usize::from(world.unknown > 0);
        aborted += usize::from(world.phase == Phase::Over && world.decided < world.ends.len());
    }
    assert!(
        had > 10_000 && unknown > 1_000 && aborted > 500,
        "{had} {unknown} {aborted}"
    );
}
