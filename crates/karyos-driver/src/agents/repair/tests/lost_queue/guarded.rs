// SPDX-License-Identifier: Apache-2.0

//! The same over the destinations of a guarded publication (ADR-0151,
//! karyos#1702): what a repair may have sent is paid for and in flight,
//! whatever its report says, and a repair queue that takes nothing keeps back
//! only its own destination.

use super::*;

const SECOND: u64 = 1_000_000_000;

/// The slot of a membership, whether it is served, and its last run.
type Row = (u32, bool, Option<(u64, u64)>);

struct Guarded {
    rig: LostRig,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<karyos_sys::applied_epoch::AppliedEpoch>,
    frontier: Arc<karyos_sys::submission_frontier::SubmissionFrontier>,
}

impl Guarded {
    /// Every destination has two messages, which emptied the bucket. The third
    /// one waited for a token when the endpoint was reset, so it is a catch-up
    /// that nobody paid for.
    fn new(destinations: &[SocketAddr]) -> Self {
        Self::with(destinations, &[1000])
    }

    /// The third datagram has messages of these `lengths`.
    fn with(destinations: &[SocketAddr], lengths: &[usize]) -> Self {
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
        let frontier = Arc::clone(&spec.frontier);
        let mut rig = LostRig::build(Shape::Destinations, destinations, &[], Some(spec));
        let cell = rig.cell.take().unwrap();
        let mut guarded = Self {
            rig,
            word,
            cell,
            frontier,
        };
        for lengths in [&[1000], lengths] {
            for length in lengths {
                let _ = guarded.rig.log.publications[0]
                    .append(&vec![2; *length], AppendOptions::default())
                    .unwrap();
            }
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

    /// The last run in the row of its first destination.
    fn proven(&self) -> Option<(u64, u64)> {
        let mut rows = karyos_sys::applied_epoch::CopiedRows::with_room_for(&self.cell);
        let _ = self.cell.try_read_rows(&mut rows).unwrap();
        let run = rows.rows().next().unwrap().runs[0]?;
        Some((run.from(), run.to()))
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows = karyos_sys::applied_epoch::CopiedRows::with_room_for(&self.cell);
        let _ = self.cell.try_read_rows(&mut rows).unwrap();
        let of = |row: karyos_sys::applied_epoch::MembershipRow| {
            let run = row.runs[0].map(|run| (run.from(), run.to()));
            (row.membership.slot, row.served, run)
        };
        rows.rows().map(of).collect()
    }

    fn in_flight(&self) -> Option<u64> {
        self.rig.outbound.guard_gate().unwrap().in_flight()
    }

    /// The guard closes at the next flush that `fault` meets.
    fn close_at_the_flush(&self, fault: RepairFault) {
        self.rig.fault(fault);
        let mut device = self.rig.paths[0].backend.device.lock().unwrap();
        device.closes = Some(Arc::clone(&self.word));
        device.cell = Some(Arc::clone(&self.cell));
    }

    /// That flush was denied. Until it returned its report nobody could take the
    /// close for an effective one.
    fn assert_nothing_applied_before_the_report(&self, fault: RepairFault) {
        let device = self.rig.paths[0].backend.device.lock().unwrap();
        let [applied] = device.applied[..] else {
            panic!("{fault:?}: one flush: {:?}", device.applied);
        };
        assert_eq!((applied.epoch, applied.in_flight), (0, 0), "{fault:?}");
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
        assert_eq!(guarded.proven(), Some((0, 2 * 1_056)), "{fault:?}");
        guarded.rig.reset();
        guarded.rig.serve();
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, 0), "{fault:?}");
        assert_eq!(guarded.tokens(), 0, "{fault:?}");
    }
}

/// A repair that the gate denied, because the guard closed at its flush. Its denial
/// alone says that nothing left. A backend that also says, or only says, that it was
/// submitted, or that names another datagram, contradicts the gate: the repair may
/// have left, so it is no proof, it is in flight, and it is a fault.
#[test]
fn a_denied_repair_proves_nothing_whatever_its_report_says() {
    for fault in [
        RepairFault::Denied,
        RepairFault::DeniedSent,
        RepairFault::DeniedTwice,
        RepairFault::DeniedStray,
    ] {
        let mut guarded = Guarded::new(&[destination(0)]);
        guarded.rig.now += SECOND;
        guarded.close_at_the_flush(fault);
        guarded.rig.round();
        guarded.assert_nothing_applied_before_the_report(fault);
        let defied = u64::from(fault != RepairFault::Denied);
        assert_eq!(guarded.in_flight(), Some(defied), "{fault:?}");
        // The close is not effective yet, or counts it.
        let applied = guarded.cell.try_read().unwrap();
        assert!(
            applied.epoch < 3 || applied.in_flight == defied,
            "{fault:?}"
        );
        let counts = guarded.rig.outbound.guard_gate().unwrap().counts();
        assert_eq!(counts.faults, defied, "{fault:?}");
        let asked = guarded.rig.asked(0);
        assert_eq!(asked.len(), usize::from(defied > 0), "{fault:?}: {asked:?}");
        guarded.rig.serve();
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, defied), "{fault:?}");
        assert_eq!(guarded.proven(), Some((0, 2 * 1_056)), "{fault:?}");
        // The third message has no proof: `Aborted` only if it cannot have left.
        let (_, at) = guarded.frontier.read(Lane::ZERO);
        let left = if defied > 0 { 3 } else { 2 };
        assert_eq!(at.sent_hi, left * 1_056, "{fault:?}: {at:?}");
        assert!(
            at.resolved < 3 * 1_056 || at.unknown_hi == 3 * 1_056,
            "{at:?}"
        );
        guarded.rig.reset();
        guarded.rig.serve();
        assert_eq!(guarded.in_flight(), Some(0), "{fault:?}");
        assert_eq!(guarded.proven(), Some((0, 2 * 1_056)), "{fault:?}");
    }
}

/// The same for a first send. What contradicts the denial is a fault of the lane, and
/// the endpoint is asked to reset: only that proves what became of the copy.
#[test]
fn a_denied_first_send_proves_nothing_whatever_its_report_says() {
    const SENT: u64 = 3 * 1_056;
    for fault in [
        RepairFault::Denied,
        RepairFault::DeniedSent,
        RepairFault::DeniedTwice,
        RepairFault::DeniedStray,
    ] {
        let mut guarded = Guarded::new(&[destination(0)]);
        guarded.rig.now += SECOND;
        guarded.rig.round();
        guarded.rig.now += SECOND;
        for _ in 0..3 {
            let _ = guarded.rig.log.publications[0]
                .append(&[3; 1000], AppendOptions::default())
                .unwrap();
        }
        {
            // The queues of more than one frame are those of the lanes.
            let mut device = guarded.rig.paths[0].backend.device.lock().unwrap();
            let lanes: Vec<_> = device.rooms.iter().map(|(queue, _)| *queue).collect();
            device.repairs = lanes;
        }
        guarded.close_at_the_flush(fault);
        guarded.rig.cycle();
        guarded.assert_nothing_applied_before_the_report(fault);
        let defied = u64::from(fault != RepairFault::Denied);
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, defied), "{fault:?}");
        assert_eq!(guarded.proven(), Some((0, SENT)), "{fault:?}");
        let counts = guarded.rig.outbound.guard_gate().unwrap().counts();
        assert_eq!(counts.faults, defied, "{fault:?}");
        let asked = guarded.rig.asked(0);
        assert_eq!(asked.len(), usize::from(defied > 0), "{fault:?}: {asked:?}");
        let (_, at) = guarded.frontier.read(Lane::ZERO);
        assert_eq!(at.sent_hi, SENT + defied * 1_056, "{fault:?}: {at:?}");
        assert_eq!(at.unknown_hi, defied * (SENT + 1_056), "{fault:?}: {at:?}");
        guarded.rig.reset();
        guarded.rig.serve();
        let applied = guarded.cell.try_read().unwrap();
        assert_eq!((applied.epoch, applied.in_flight), (3, 0), "{fault:?}");
        assert_eq!(guarded.proven(), Some((0, SENT)), "{fault:?}");
    }
}

/// The members of another table are others, also when it changed as often as the one
/// before it, and also when a receiver has the slot and the generation that another
/// one had there: what was proven for that one is not its own. In the last table nobody
/// is at the destination, and the one before is served no more all the same.
#[test]
fn the_members_of_another_table_begin_with_nothing() {
    const SENT: u64 = 2 * 1_056;
    for (boot, order) in [(7, [1, 0]), (9, [0, 1]), (9, [1, 1])] {
        let mut guarded = Guarded::new(&[destination(0)]);
        let _ = karyos_sys::guard::close(&guarded.word.words()[0]).unwrap();
        guarded.rig.serve();
        assert_eq!(guarded.rows(), [(0, true, Some((0, SENT)))]);

        let mut guarded = Guarded::new(&[destination(0)]);
        guarded.rig.outbound.attach_membership(members(boot, order));
        guarded.rig.serve();
        guarded.rig.now += SECOND;
        guarded.rig.round();
        let _ = karyos_sys::guard::close(&guarded.word.words()[0]).unwrap();
        guarded.rig.serve();
        let mut rows = guarded.rows();
        rows.sort_unstable();
        let mut expected = vec![(0, false, Some((0, SENT)))];
        if order.contains(&0) {
            let slot = u32::from(order[0]);
            expected.push((slot, true, Some((SENT, SENT + 1_056))));
        }
        expected.sort_unstable();
        assert_eq!(rows, expected, "{boot} {order:?}");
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

/// karyos#1732: the same for the catch-up of a destination, of two messages, that
/// waits for two tokens while a repair that was paid for finds the queue full.
#[test]
fn a_full_queue_ends_the_wait_of_no_catch_up() {
    let mut guarded = Guarded::with(&[destination(0)], &[32, 32]);
    guarded.rig.fault(RepairFault::Busy);
    assert_eq!(guarded.rig.repair(0)[0], 1);
    assert_eq!(guarded.rig.repair(0)[0], 0, "full");
    let before = guarded.rig.sent()[0];
    let _ = guarded.rig.log.publications[0]
        .append(&[3; 1000], AppendOptions::default())
        .unwrap();
    guarded.rig.now += SECOND;
    for _ in 0..3 {
        guarded.rig.round();
        guarded.rig.serve();
        assert_eq!(guarded.rig.sent()[0], before, "it saves up");
        assert_eq!(guarded.tokens(), 1);
    }
    guarded.rig.paths[0]
        .backend
        .device
        .lock()
        .unwrap()
        .faulted
        .clear();
    guarded.rig.now += SECOND;
    guarded.rig.round();
    assert_eq!(guarded.rig.sent()[0], before + 2, "both repairs");
    assert_eq!(guarded.tokens(), 0);
}
