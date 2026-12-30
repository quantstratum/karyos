// SPDX-License-Identifier: Apache-2.0

//! A guard with a rate on one path and over redundant paths: when a repair keeps
//! first sends waiting (karyos#1732), and what a datagram that may have left cost
//! (karyos#1736).

use karyos_sys::outcome_ring::Kind;

use super::*;

const SECOND: u64 = 1_000_000_000;

/// A guarded publication of a message for each second, two at once. Its gate began
/// after the first datagram, so nobody paid for that one, and the second and the
/// third emptied the bucket.
pub(super) struct Rated {
    pub(super) rig: LostRig,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<karyos_sys::applied_epoch::AppliedEpoch>,
    frontier: Arc<karyos_sys::submission_frontier::SubmissionFrontier>,
    /// How many messages there are.
    pub(super) count: u32,
}

/// Reports of a flush that do not say what became of the datagram.
const REPORTS: [RepairFault; 3] = [RepairFault::Missing, RepairFault::Stray, RepairFault::Twice];

/// What happens next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Close,
    Send,
    Reset,
}

impl Rated {
    pub(super) fn new(shape: Shape) -> Self {
        Self::after(LostRig::new(shape))
    }

    /// The gate begins after what `rig` sent.
    fn after(mut rig: LostRig) -> Self {
        let before = rig.sent()[0];
        let policy = karyos_sys::rate_limit::RatePolicy {
            messages: karyos_sys::rate_limit::Rate {
                per_second: 1,
                burst: 2,
            },
            bytes: None,
        };
        let word = open_guard();
        let (spec, _) = guard_spec(&word, Some(policy));
        let (cell, frontier) = (Arc::clone(&spec.cell), Arc::clone(&spec.frontier));
        rig.outbound.guard(spec, 0).unwrap();
        let mut rated = Self {
            rig,
            word,
            cell,
            frontier,
            count: 1,
        };
        rated.publish(2);
        rated.rig.serve();
        assert_eq!(rated.sent(), before + 2);
        assert_eq!(rated.tokens(), 0);
        rated
    }

    fn publish(&mut self, count: u32) {
        self.count += count;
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

    pub(super) fn in_flight(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.in_flight().unwrap()
    }

    /// The applied epoch and the work in flight of the acknowledgement.
    pub(super) fn applied(&self) -> (u64, u64) {
        let applied = self.cell.try_read().unwrap();
        (applied.epoch, applied.in_flight)
    }

    pub(super) fn close(&mut self) {
        self.go_on(Next::Close);
    }

    pub(super) fn tokens(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.message_tokens().unwrap()
    }

    /// A NAK for the message at `start`, and a round of repairs.
    pub(super) fn repair(&mut self, start: u64) {
        self.repair_of(start, 1056);
    }

    fn repair_of(&mut self, start: u64, length: u32) {
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length,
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

    /// What the next first send on every path meets.
    fn first_send_fault(&self, fault: RepairFault) {
        for path in &self.rig.paths {
            // The queues of more than one frame are those of the lanes.
            let mut device = path.backend.device.lock().unwrap();
            let lanes: Vec<_> = device.rooms.iter().map(|(queue, _)| *queue).collect();
            device.repairs = lanes;
        }
        self.fault(fault);
    }

    /// Both tokens are back.
    pub(super) fn refill(&mut self) {
        self.rig.now += 2 * SECOND;
        self.rig.cycle();
        assert_eq!(self.tokens(), 2);
    }

    /// Goes on, up to a reset. One of the two tokens stays taken all the time, and
    /// only a message that is sent for the first time takes the other one.
    fn keeps_its_token(&mut self, next: Next, what: &str) {
        let known = self.count;
        assert_eq!(self.tokens(), 1, "{what}");
        assert!(self.rig.outbound.needs_reset(), "{what}");
        for next in [next, Next::Reset] {
            self.go_on(next);
            let new = self.rig.paths.iter().any(|path| {
                let sent = path.sent.lock().unwrap();
                sent.iter().any(|offset| *offset >= known * 1056)
            });
            assert_eq!(self.tokens(), 1 - u64::from(new), "{what}: {next:?}");
        }
    }

    fn go_on(&mut self, next: Next) {
        match next {
            Next::Close => {
                let _ = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
            }
            Next::Send => self.publish(1),
            Next::Reset => {
                for path in 0..self.rig.paths.len() {
                    self.rig.reset_path(path);
                }
            }
        }
        self.rig.serve();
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

/// One repair waits for two tokens, and another one, paid for before, finds the
/// queue full. That ends no wait but its own: first sends do not take the token that
/// comes, and the first repair leaves once it can pay and the queue has room.
#[test]
fn a_full_queue_ends_the_wait_of_no_other_repair() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        let mut rig = LostRig::new(shape);
        for _ in 0..2 {
            let _ = rig.log.publications[0]
                .append(&[2; 32], AppendOptions::default())
                .unwrap();
        }
        rig.serve();
        let mut rated = Rated::after(rig);
        // The repair of a message that was paid for fills the queue.
        rated.fault(RepairFault::Busy);
        rated.repair(FRAME + 128);
        let before = rated.sent();
        rated.repair_of(FRAME, 128);
        rated.repair(2 * FRAME + 128);
        rated.publish(1);
        rated.rig.now += SECOND;
        for _ in 0..3 {
            rated.rig.round();
            rated.rig.serve();
            assert_eq!(rated.sent(), before, "{shape:?}: it saves up");
            assert_eq!(rated.tokens(), 1, "{shape:?}");
        }
        for path in &rated.rig.paths {
            path.backend.device.lock().unwrap().faulted.clear();
        }
        rated.rig.now += SECOND;
        rated.rig.round();
        assert_eq!(rated.sent(), before + 2, "{shape:?}: both repairs");
        assert_eq!(rated.tokens(), 0, "{shape:?}");
        rated.rig.now += SECOND;
        rated.rig.serve();
        assert_eq!(rated.sent(), before + 3, "{shape:?}: the first send");
    }
}

/// karyos#1736: a first send that the gate let through, and whose report is missing,
/// of another datagram or doubled on every path, may have left. Its token stays
/// taken after a close, after the next send of the lane and after a reset.
#[test]
fn a_first_send_without_a_conclusive_report_keeps_its_token() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        for fault in REPORTS {
            for next in [Next::Close, Next::Send, Next::Reset] {
                let what = format!("{shape:?} {fault:?} {next:?}");
                let mut rated = Rated::new(shape);
                // The first message is paid for too: a reset sends it again.
                rated.refill();
                rated.repair(0);
                rated.refill();
                rated.first_send_fault(fault);
                rated.publish(1);
                rated.rig.cycle();
                assert_eq!(rated.sent(), 5, "{what}: it left");
                rated.keeps_its_token(next, &what);
            }
        }
    }
}

/// The same for a repair that is a first exposure.
#[test]
fn a_repair_without_a_conclusive_report_keeps_its_token() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        for fault in REPORTS {
            for next in [Next::Close, Next::Send, Next::Reset] {
                let what = format!("{shape:?} {fault:?} {next:?}");
                let mut rated = Rated::new(shape);
                rated.refill();
                rated.fault(fault);
                rated.repair(0);
                assert_eq!(rated.sent(), 4, "{what}: it left");
                rated.keeps_its_token(next, &what);
            }
        }
    }
}

/// A copy that is reported pending did not leave: its token comes back with it, as
/// the close takes it back.
#[test]
fn a_first_send_that_comes_back_gives_its_token_back() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        let mut rated = Rated::new(shape);
        rated.refill();
        rated.first_send_fault(RepairFault::Blocked);
        rated.publish(1);
        rated.rig.cycle();
        assert_eq!(rated.sent(), 3, "{shape:?}: no room");
        assert_eq!(rated.tokens(), 1, "{shape:?}: it is still to leave");
        rated.go_on(Next::Close);
        assert_eq!(rated.tokens(), 2, "{shape:?}");
        assert_eq!(rated.sent(), 3, "{shape:?}");
    }
}

/// karyos#1746: the guard closes at the flush of a repair or of a first send, on one
/// path or on either of two. The denial alone says that nothing left: the close is
/// effective in the same cycle, once the report was read. A report that contradicts
/// the denial says that the copy may have left: it is in flight until the reset that
/// its path asks for, and it is a fault of its lane.
#[test]
fn a_close_waits_for_the_report_of_a_denied_copy() {
    let faults = [
        RepairFault::Denied,
        RepairFault::DeniedSent,
        RepairFault::DeniedTwice,
        RepairFault::DeniedStray,
    ];
    for (shape, path) in [
        (Shape::OnePath, 0),
        (Shape::TwoPaths, 0),
        (Shape::TwoPaths, 1),
    ] {
        for fault in faults {
            for repair in [true, false] {
                denied(shape, path, fault, repair);
            }
        }
    }
}

impl Rated {
    /// The outcome of the first `count` messages.
    pub(super) fn outcomes(&self, count: u32) -> Vec<Option<Kind>> {
        let outcome = |message| {
            let start = u64::from(message) * 1_056;
            let range = (start, start + 1_056);
            crate::guard_streams::decide_message(&self.frontier, Lane::ZERO, range)
                .map(|(kind, _)| kind)
        };
        (0..count).map(outcome).collect()
    }
}

fn denied(shape: Shape, path: usize, fault: RepairFault, repair: bool) {
    let what = format!("{shape:?}, path {path}, {fault:?}, repair: {repair}");
    let defied = u64::from(fault != RepairFault::Denied);
    let mut rated = Rated::new(shape);
    rated.refill();
    let (cell, before) = (Arc::clone(&rated.cell), rated.count);
    let submitted = vec![Some(Kind::Submitted); before as usize];
    assert_eq!(rated.outcomes(before), submitted, "{what}");
    {
        let mut device = rated.rig.paths[path].backend.device.lock().unwrap();
        if !repair {
            // The queues of more than one frame are those of the lanes.
            device.repairs = device.rooms.iter().map(|(queue, _)| *queue).collect();
        }
        device.repair_fault = Some(fault);
        // Whenever it is asked for that queue.
        device.again = true;
        device.closes = Some(Arc::clone(&rated.word));
        device.cell = Some(Arc::clone(&cell));
    }
    if repair {
        rated.repair(0);
        assert_eq!(cell.try_read().unwrap().epoch, 0, "{what}");
    }
    rated.publish(3);
    rated.rig.cycle();
    // Before the flush returned its report.
    let read = rated.rig.paths[path]
        .backend
        .device
        .lock()
        .unwrap()
        .applied
        .clone();
    assert!(!read.is_empty(), "{what}");
    assert!(read.iter().all(|at| at.epoch == 0), "{what}: {read:?}");
    let applied = cell.try_read().unwrap();
    assert_eq!((applied.epoch, applied.in_flight), (3, defied), "{what}");
    // The first path had sent its copy before the second one was denied.
    let sent = u32::from(path == 1);
    assert_eq!(rated.tokens(), 2 - u64::from(sent), "{what}");
    let counts = rated.rig.outbound.guard_gate().unwrap().counts();
    assert_eq!(counts.faults, defied, "{what}");
    let position = applied.positions[0];
    // Of the three new messages the first alone was offered, unless a repair was
    // denied before. Another path had sent it, or it may have left.
    let first = match (repair, sent > 0) {
        (false, true) => Kind::Submitted,
        (false, false) if defied > 0 => Kind::Unknown,
        _ => Kind::Aborted,
    };
    let outcomes = rated.outcomes(before + 3);
    let expected = [first, Kind::Aborted, Kind::Aborted].map(Some);
    assert_eq!(outcomes[before as usize..], expected, "{what}");
    // One of unknown outcome leaves those before it in doubt that nobody read yet.
    if first != Kind::Unknown {
        assert_eq!(outcomes[..before as usize], submitted, "{what}");
    }
    let asked = rated.rig.asked(0);
    let own = [EndpointId(u32::try_from(path).unwrap() + 1)];
    assert_eq!(asked, own[..usize::from(defied > 0)], "{what}");
    rated.rig.serve();
    assert_eq!(cell.try_read().unwrap().in_flight, defied, "{what}");
    rated.rig.reset_path(path);
    rated.rig.serve();
    let applied = cell.try_read().unwrap();
    assert_eq!((applied.epoch, applied.in_flight), (3, 0), "{what}");
    assert_eq!(applied.positions[0], position, "{what}");
    assert_eq!(rated.outcomes(before + 3), outcomes, "{what}");
}
