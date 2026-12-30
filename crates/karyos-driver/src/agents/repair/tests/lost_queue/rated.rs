// SPDX-License-Identifier: Apache-2.0

//! A guard with a rate on one path and over redundant paths: when a repair keeps
//! first sends waiting (karyos#1732).

use super::*;

const SECOND: u64 = 1_000_000_000;

/// A guarded publication of a message for each second, two at once. Its gate began
/// after the first message, so nobody paid for that one, and the second and the
/// third emptied the bucket.
struct Rated {
    rig: LostRig,
}

impl Rated {
    fn new(shape: Shape) -> Self {
        let mut rig = LostRig::new(shape);
        let policy = karyos_sys::rate_limit::RatePolicy {
            messages: karyos_sys::rate_limit::Rate {
                per_second: 1,
                burst: 2,
            },
            bytes: None,
        };
        let (spec, _) = guard_spec(&open_guard(), Some(policy));
        rig.outbound.guard(spec, 0).unwrap();
        let mut rated = Self { rig };
        rated.publish(2);
        rated.rig.serve();
        assert_eq!(rated.sent(), 3);
        assert_eq!(rated.tokens(), 0);
        rated
    }

    fn publish(&mut self, count: usize) {
        for _ in 0..count {
            let _ = self.rig.log.publications[0]
                .append(&[2; 1000], AppendOptions::default())
                .unwrap();
        }
    }

    /// What each of its paths sent.
    fn sent(&self) -> usize {
        let sent = self.rig.sent();
        assert!(sent.iter().all(|path| *path == sent[0]), "{sent:?}");
        sent[0]
    }

    fn tokens(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.message_tokens().unwrap()
    }

    /// A NAK for the message at `start`, and a round of repairs.
    fn repair(&mut self, start: u64) {
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length: 1056,
                start,
            },
        };
        let queued =
            self.rig
                .outbound
                .nak_at(destination(0), &nak, MEMBER, (0, true), self.rig.now);
        assert_eq!(queued, NakOutcome::Queued);
        self.rig.round();
    }

    /// What the next repair on every path meets.
    fn fault(&self, fault: RepairFault) {
        for path in &self.rig.paths {
            path.backend.device.lock().unwrap().repair_fault = Some(fault);
        }
    }
}

/// karyos#1732: a repair waited for the rate. Once the bucket can pay and the repair
/// queue is full, or its socket would block, new data leaves.
#[test]
fn a_repair_that_the_rate_could_pay_for_holds_back_no_first_send() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        for fault in [RepairFault::Busy, RepairFault::Blocked] {
            let what = format!("{shape:?} {fault:?}");
            let mut rated = Rated::new(shape);
            if fault == RepairFault::Busy {
                // The repair of a message that was paid for fills the queue.
                rated.fault(fault);
                rated.repair(FRAME);
                assert_eq!(rated.sent(), 4, "{what}");
            }
            rated.repair(0);
            rated.fault(fault);
            rated.publish(1);
            rated.rig.serve();
            let before = rated.sent();
            assert_eq!(
                before,
                3 + usize::from(fault == RepairFault::Busy),
                "{what}"
            );
            rated.rig.now += SECOND;
            rated.rig.serve();
            assert_eq!(rated.sent(), before, "{what}: the repair goes first");
            assert_eq!(rated.tokens(), 1, "{what}");

            rated.rig.round();
            assert_eq!(rated.sent(), before, "{what}: no repair leaves");
            rated.rig.serve();
            assert_eq!(rated.sent(), before + 1, "{what}: new data");
            assert_eq!(rated.tokens(), 0, "{what}");
            assert!(!rated.rig.outbound.needs_reset(), "{what}");
        }
    }
}

/// A repair that the rate cannot pay for still goes before first sends once it can,
/// also when it is asked for again in between.
#[test]
fn a_repair_that_the_rate_cannot_pay_for_goes_before_first_sends() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        let mut rated = Rated::new(shape);
        rated.repair(0);
        rated.publish(1);
        for _ in 0..3 {
            rated.rig.serve();
            rated.rig.round();
        }
        assert_eq!(rated.sent(), 3, "{shape:?}");
        rated.rig.now += SECOND;
        rated.rig.serve();
        assert_eq!(rated.sent(), 3, "{shape:?}: it waits for the repair");
        rated.rig.round();
        assert_eq!(rated.sent(), 4, "{shape:?}: the repair");
        assert_eq!(rated.tokens(), 0, "{shape:?}: it paid");
        rated.rig.serve();
        assert_eq!(rated.sent(), 4, "{shape:?}");
        rated.rig.now += SECOND;
        rated.rig.serve();
        assert_eq!(rated.sent(), 5, "{shape:?}: the first send");
    }
}
