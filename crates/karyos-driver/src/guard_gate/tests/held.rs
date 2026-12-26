// SPDX-License-Identifier: Apache-2.0

//! Two and more lanes that are always busy under one rate (karyos#1644): the
//! tokens go by the quanta, whatever a head costs.

use karyos_sys::rate_policy_slot::{SLOT_WORDS, publish};

use super::*;

const Q: u64 = 256;

/// Lanes that each stage one kind of datagram, bytes and messages started.
struct Busy {
    f: Fixture,
    kinds: Vec<(u16, u64)>,
    quanta: Vec<u64>,
    bytes: Vec<u64>,
    frames: Vec<u64>,
    forfeited: u64,
}

impl Busy {
    fn new(quanta: &[u64], kinds: &[(u16, u64)], policy: RatePolicy) -> Self {
        let mut f = Fixture::new(quanta.len(), Some(policy));
        f.sender = LaneSender::new(
            DrrConfig::new(quanta, u64::from(MAX_FRAME)).unwrap(),
            &f.queues,
            usize::from(BOUND),
        )
        .unwrap();
        Self {
            f,
            kinds: kinds.to_vec(),
            quanta: quanta.to_vec(),
            bytes: vec![0; quanta.len()],
            frames: vec![0; quanta.len()],
            forfeited: 0,
        }
    }

    /// One call at `now`, with every lane backlogged and room in the socket.
    fn call(&mut self, now: u64, work: u32) {
        for (lane, &(len, messages)) in self.kinds.iter().enumerate() {
            while self.f.sender.pending(lane).unwrap() < usize::from(BOUND) {
                let _ = self.f.stage_with(lane, len, messages, None);
            }
        }
        while self.f.socket.remaining_sends() < 64 {
            self.f.accept(1);
        }
        self.f.gate.set_now(now);
        let budget = Budget {
            work,
            bytes: 10_000,
        };
        let report = self
            .f
            .sender
            .serve(&mut self.f.tx, &mut self.f.gate, budget);
        assert_eq!(report.failure, None);
        for (lane, entry) in report.drr.lanes.iter().take(self.kinds.len()).enumerate() {
            self.bytes[lane] += entry.served_bytes;
            self.frames[lane] += entry.served_frames;
            self.forfeited += entry.forfeited;
        }
    }

    /// No lane is further ahead of another, in charged bytes for its quantum,
    /// than one visit and one datagram.
    fn assert_even(&self, what: &str) {
        for (a, &qa) in self.quanta.iter().enumerate() {
            for (b, &qb) in self.quanta.iter().enumerate() {
                // served / quantum, both sides times both quanta.
                let ahead = self.bytes[a] * qb;
                let most = self.bytes[b] * qa + (qa + u64::from(MAX_FRAME)) * qb;
                assert!(ahead <= most, "{what}: {:?}", self.bytes);
            }
        }
    }
}

fn byte_rate() -> RatePolicy {
    RatePolicy {
        messages: Rate {
            per_second: 1_000,
            burst: 1_000,
        },
        bytes: Some(Rate {
            per_second: 64,
            burst: u64::from(MAX_FRAME),
        }),
    }
}

/// Lanes that are always busy share the rate by their quanta, in bytes: a
/// head of one message does not keep out one of four, nor one of 64 bytes one
/// of 256, however few probes a call has. Nothing is forfeited, and the rate is
/// used: at most a tenth is lost to a full bucket.
#[test]
fn busy_lanes_share_the_rate_by_their_quanta() {
    type Case<'a> = (&'a [u64], &'a [(u16, u64)], RatePolicy);
    let cases: [Case<'_>; 7] = [
        (&[Q, Q], &[(64, 1), (64, 1)], rate(1, 1)),
        (&[Q, Q], &[(64, 1), (64, 2)], rate(1, 4)),
        (&[Q, Q], &[(64, 1), (64, 4)], rate(1, 4)),
        (&[Q, Q], &[(64, 4), (64, 1)], rate(1, 4)),
        (&[Q, Q], &[(64, 1), (256, 1)], byte_rate()),
        (&[3 * Q, Q], &[(64, 1), (64, 1)], rate(1, 1)),
        (&[3 * Q, Q, Q], &[(64, 1), (64, 1), (64, 1)], rate(1, 1)),
    ];
    const SECONDS: u64 = 200;
    for (quanta, kinds, policy) in cases {
        for work in [1, 2, 3, 64] {
            let what = format!("quanta {quanta:?}, {kinds:?}, work {work}");
            let mut busy = Busy::new(quanta, kinds, policy);
            // As many probes a second for each budget.
            let calls = 64 / u64::from(work) * 10;
            for call in 0..SECONDS * calls {
                busy.call(call * (SECOND / calls), work);
                busy.assert_even(&what);
            }
            assert_eq!(busy.forfeited, 0, "{what}");
            let spent: u64 = match policy.bytes {
                Some(_) => busy.bytes.iter().sum::<u64>() / 64,
                None => {
                    let costs = kinds.iter().map(|(_, messages)| messages);
                    costs
                        .zip(&busy.frames)
                        .map(|(cost, sent)| cost * sent)
                        .sum()
                }
            };
            assert!(spent >= SECONDS * 9 / 10, "{what}: {spent} spent");
        }
    }
}

/// The later frames of a large message start none, so under a message rate
/// alone they cost no token: they go on while another lane waits, also while a
/// repair does.
#[test]
fn a_large_message_goes_on_beside_a_lane_that_waits() {
    for repair in [false, true] {
        let mut f = Fixture::new(2, Some(rate(1, 1)));
        f.stage(0);
        f.stage(0);
        f.accept(4);
        let report = f.serve(0);
        assert_eq!(served(&report, 0), 64);
        assert_eq!(f.sender.drr().waiting(), Some(0));
        if repair {
            assert!(!f.gate.affords_repair(64, 1));
        }
        for _ in 0..3 {
            f.stage_with(1, MAX_FRAME, 0, None);
        }
        let report = f.serve(0);
        assert_eq!(served(&report, 1), 3 * Q, "repair {repair}");
        assert_eq!(report.drr.lanes[0].forfeited, 0);
        assert_eq!(f.sender.drr().waiting(), Some(0));
        assert_eq!(f.gate.message_tokens(), Some(0));
    }
}

/// A repair that waits for the rate goes first, and the lane that waited keeps
/// its place: once the repair took its token, the next one is that lane's.
#[test]
fn a_waiting_lane_keeps_its_place_behind_a_repair() {
    let mut f = Fixture::new(2, Some(rate(1, 1)));
    f.accept(4);
    f.stage(1);
    f.stage(1);
    let report = f.serve(0);
    assert_eq!(served(&report, 1), 64);
    assert_eq!(f.sender.drr().waiting(), Some(1));
    f.stage(0);
    assert!(!f.gate.affords_repair(64, 1));
    let report = f.serve(SECOND);
    assert_eq!((served(&report, 0), served(&report, 1)), (0, 0));
    assert_eq!(f.gate.message_tokens(), Some(1), "kept for the repair");
    assert_eq!(f.sender.drr().waiting(), Some(1));
    assert!(f.gate.affords_repair(64, 1));
    assert!(f.gate.check_repair(0, (64, 1), &mut false));
    f.gate.end_repairs(false);
    let report = f.serve(2 * SECOND);
    assert_eq!((served(&report, 0), served(&report, 1)), (0, 64));
    let report = f.serve(3 * SECOND);
    assert_eq!((served(&report, 0), served(&report, 1)), (64, 0));
}

/// A head staged before a policy lowered the burst pays in parts, each denied
/// at its flush but the last. Its lane waits meanwhile and forfeits nothing,
/// and the other lane gets no token between the parts.
#[test]
fn a_head_paid_in_parts_keeps_the_turn_of_its_lane() {
    let mut f = Fixture::new(2, Some(rate(1, 5)));
    f.accept(4);
    let _ = f.stage_with(0, FRAME, 5, None);
    let (_, end, _) = f.stage_with(0, FRAME, 5, None);
    f.stage(1);
    let report = f.serve(0);
    assert_eq!((served(&report, 0), served(&report, 1)), (64, 0));
    let slot = Arc::new(HeapWords::zeroed(SLOT_WORDS));
    f.gate
        .set_policy_slot(Arc::clone(&slot) as Arc<dyn SharedWords>);
    publish(slot.words(), 0, 1, &rate(1, 2));
    // Two, two and one: five seconds.
    for at in 1..=5 {
        let report = f.serve(at * SECOND);
        let sent = if at == 5 { 64 } else { 0 };
        assert_eq!(served(&report, 0), sent, "{at} s");
        assert_eq!(served(&report, 1), 0, "{at} s");
        let lane = report.drr.lanes[0];
        // The rest of the visit, once the lane is empty.
        assert_eq!(lane.forfeited, if at == 5 { Q - 128 } else { 0 });
        assert_eq!(lane.credits, 0, "{at} s");
    }
    assert_eq!(f.gate.last_submitted(lane(0)), end);
    let report = f.serve(6 * SECOND);
    assert_eq!(served(&report, 1), 64);
}

/// Under a byte rate a later frame of a large message costs its
/// bytes, so it takes none while another lane or a repair waits.
#[test]
fn a_later_frame_that_costs_bytes_waits() {
    for repair in [false, true] {
        let mut f = Fixture::new(2, Some(byte_rate()));
        f.accept(4);
        f.stage_with(0, MAX_FRAME, 1, None);
        f.stage_with(0, MAX_FRAME, 1, None);
        let report = f.serve(0);
        assert_eq!(served(&report, 0), Q);
        f.stage_with(1, 64, 0, None);
        let _ = f.serve(0);
        assert_eq!(f.sender.drr().waiting(), Some(0));
        if repair {
            assert!(!f.gate.affords_repair(256, 1));
        }
        let report = f.serve(SECOND);
        assert_eq!(
            (served(&report, 0), served(&report, 1)),
            (0, 0),
            "repair {repair}"
        );
        assert_eq!(f.gate.byte_tokens(), Some(64), "repair {repair}");
    }
}
