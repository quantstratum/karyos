// SPDX-License-Identifier: Apache-2.0

//! The same over the destinations of a guarded publication (ADR-0151,
//! karyos#1702): what a repair may have sent is paid for and in flight,
//! whatever its report says, and a repair queue that takes nothing keeps back
//! only its own destination.

use super::*;

const SECOND: u64 = 1_000_000_000;

struct Guarded {
    rig: LostRig,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<karyos_sys::applied_epoch::AppliedEpoch>,
}

impl Guarded {
    /// Every destination has two messages, which emptied the bucket. The third
    /// one waited for a token when the endpoint was reset, so it is a catch-up
    /// that nobody paid for.
    fn new(destinations: &[SocketAddr]) -> Self {
        let word = open_guard();
        // One token for each second, and a cycle takes no time.
        let policy = karyos_sys::rate_limit::RatePolicy {
            messages: karyos_sys::rate_limit::Rate {
                per_second: 1,
                burst: 2,
            },
            bytes: None,
        };
        let (spec, _) = guard_spec(&word, Some(policy));
        let mut rig = LostRig::build(Shape::Destinations, destinations, &[], Some(spec));
        let cell = rig.cell.take().unwrap();
        let mut guarded = Self { rig, word, cell };
        for _ in 0..2 {
            let _ = guarded.rig.log.publications[0]
                .append(&[2; 1000], AppendOptions::default())
                .unwrap();
            guarded.rig.serve();
        }
        assert_eq!(guarded.rig.sent()[0], 2 * destinations.len());
        guarded.rig.reset();
        guarded.rig.serve();
        guarded.rig.round();
        assert_eq!(guarded.rig.sent()[0], 2 * destinations.len(), "it waits");
        assert_eq!(guarded.tokens(), 0);
        guarded
    }

    fn tokens(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.message_tokens().unwrap()
    }

    fn in_flight(&self) -> Option<u64> {
        self.rig.outbound.guard_gate().unwrap().in_flight()
    }
}

/// ADR-0151, 4.6 and section 6: a repair that was let through and has no
/// report, or one that contradicts it, may have left. Its tokens stay, and it is
/// in flight until the reset that its queue asks for.
#[test]
fn a_repair_without_a_conclusive_report_is_paid_for_and_in_flight() {
    for fault in [RepairFault::Missing, RepairFault::Stray, RepairFault::Twice] {
        let mut guarded = Guarded::new(&[destination(0)]);
        guarded.rig.now += SECOND;
        guarded.rig.fault(fault);
        guarded.rig.round();
        assert_eq!(guarded.tokens(), 0, "{fault:?}");
        assert_eq!(guarded.in_flight(), Some(1), "{fault:?}");
        assert_eq!(guarded.rig.asked(0), [EndpointId(1)], "{fault:?}");
        let _ = karyos_sys::guard::close(&guarded.word.words()[0]).unwrap();
        guarded.rig.serve();
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, 1), "{fault:?}");
        // It proves nothing: only the two messages before it are.
        let mut rows = karyos_sys::applied_epoch::CopiedRows::with_room_for(&guarded.cell);
        let _ = guarded.cell.try_read_rows(&mut rows).unwrap();
        let row = rows.rows().next().unwrap();
        let proven = karyos_sys::applied_epoch::ProvenRun::new(0, 2 * 1_056);
        assert_eq!(row.runs[0], proven, "{fault:?}");
        guarded.rig.reset();
        guarded.rig.serve();
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, 0), "{fault:?}");
        assert_eq!(guarded.tokens(), 0, "{fault:?}");
    }
}

/// The same queue takes nothing more until that reset, also when its backend
/// would: only the reset proves what became of the one before. Its repairs keep
/// back nobody else meanwhile, and they go on after it.
#[test]
fn a_repair_queue_without_a_conclusive_report_takes_nothing_until_the_reset() {
    for fault in [RepairFault::Missing, RepairFault::Stray, RepairFault::Twice] {
        let mut guarded = Guarded::new(&[destination(0), destination(1)]);
        guarded.rig.fault(fault);
        assert_eq!(guarded.rig.repair(0)[0], 1, "{fault:?}: it left");
        assert_eq!(guarded.in_flight(), Some(1), "{fault:?}");
        assert_eq!(guarded.rig.repair(0)[0], 0, "{fault:?}: not trusted");
        // The first destination's catch-up waits for the reset, not for a
        // token, so the other's gets it.
        let before = guarded.rig.sent()[0];
        for _ in 0..4 {
            guarded.rig.now += SECOND;
            guarded.rig.round();
        }
        assert_eq!(guarded.rig.sent()[0], before + 1, "{fault:?}: the other's");
        let _ = guarded.rig.log.publications[0]
            .append(&[3; 1000], AppendOptions::default())
            .unwrap();
        guarded.rig.serve();
        assert_eq!(guarded.rig.sent()[0], before + 3, "{fault:?}: new data");
        assert_eq!(guarded.in_flight(), Some(1), "{fault:?}");
        assert_eq!(guarded.rig.outbound.repair_queues_lost(), 1, "{fault:?}");

        guarded.rig.reset();
        guarded.rig.serve();
        assert_eq!(guarded.in_flight(), Some(0), "{fault:?}");
        assert!(guarded.rig.repair(0)[0] > 0, "{fault:?}: served again");
    }
}

/// A repair that waited for the rate keeps its turn only while the rate is what
/// it waits for. Once the bucket can pay and its queue is full, or its socket
/// would block, the other destination's repair and new data go on.
#[test]
fn a_repair_that_the_rate_could_pay_for_keeps_no_turn_at_it() {
    for fault in [RepairFault::Busy, RepairFault::Blocked] {
        let mut guarded = Guarded::new(&[destination(0), destination(1)]);
        // The first destination's queue takes nothing after this.
        guarded.rig.fault(fault);
        let left = usize::from(fault == RepairFault::Busy);
        assert_eq!(guarded.rig.repair(0)[0], left, "{fault:?}: no tokens");
        let before = guarded.rig.sent()[0];
        for _ in 0..4 {
            guarded.rig.now += SECOND;
            guarded.rig.round();
        }
        assert_eq!(guarded.rig.sent()[0], before + 1, "{fault:?}: the other's");
        let _ = guarded.rig.log.publications[0]
            .append(&[3; 1000], AppendOptions::default())
            .unwrap();
        guarded.rig.serve();
        assert_eq!(guarded.rig.sent()[0], before + 3, "{fault:?}: new data");
        assert!(!guarded.rig.outbound.needs_reset(), "{fault:?}");
    }
}
