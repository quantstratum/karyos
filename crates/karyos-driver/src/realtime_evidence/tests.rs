// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::cell::RefCell;
use std::rc::Rc;

use karyos_sys::trace_mirror::{TraceMirrorReader, trace_mirror};
use karyos_trace::clocks::realtime::{
    Collection, NumberedRecord, REALTIME_EVIDENCE_VERSION, RealtimeRecord, RealtimeSnapshot,
};
use proptest::prelude::*;

use super::*;

const DRIVER: [u64; 2] = [0x0123, 0x4567];
/// A Unix time in ns.
const UNIX: i64 = 1_796_109_712_381_686_591;
/// The monotonic time at which the tests begin.
const BEGIN: u64 = 5_000_000_000;

/// A host whose clocks and kernel do as a test says.
#[derive(Debug)]
struct World {
    now: u64,
    offset: i64,
    /// What the armed timer will say.
    notice: ClockNotice,
    reads_fail: bool,
    arms_fail: bool,
    /// Nanoseconds that each part of a reading takes. With 0 the clocks stand
    /// still during one.
    pace: u64,
    /// A set of the clock while the next timer is created, unseen by it.
    set_at_arm: i64,
    /// Whether the next timer has a notice as soon as it is armed.
    notice_at_arm: bool,
    armed: u32,
    /// Every change of the offset: the first time at which it holds.
    truth: Vec<(u64, i64)>,
}

impl World {
    fn set(&mut self, step: i64) {
        self.offset += step;
        self.truth.push((self.now, self.offset));
    }

    /// A set that the kernel gives notice of.
    fn set_with_notice(&mut self, step: i64) {
        self.set(step);
        self.notice = ClockNotice::Set;
    }

    fn realtime(&mut self) -> u64 {
        self.now += 41 * self.pace;
        let read = self.now.checked_add_signed(self.offset).unwrap();
        self.now += 34 * self.pace;
        read
    }
}

#[derive(Debug, Clone)]
struct Fake(Rc<RefCell<World>>);

impl Host for Fake {
    /// Which timer it is.
    type Timer = u32;
    const SUPPORTED: bool = true;

    fn read(&mut self) -> Option<(u64, u64, u64)> {
        let mut world = self.0.borrow_mut();
        world.now += 20 * world.pace;
        let before = world.now;
        let realtime = world.realtime();
        (!world.reads_fail).then_some((before, realtime, world.now))
    }

    fn arm(&mut self) -> Option<u32> {
        let mut world = self.0.borrow_mut();
        if world.arms_fail {
            return None;
        }
        let step = std::mem::take(&mut world.set_at_arm);
        if step != 0 {
            world.set(step);
        }
        world.armed += 1;
        world.notice = if std::mem::take(&mut world.notice_at_arm) {
            ClockNotice::Set
        } else {
            ClockNotice::Clean
        };
        Some(world.armed)
    }

    fn check(&mut self, timer: &u32) -> ClockNotice {
        let mut world = self.0.borrow_mut();
        assert_eq!(*timer, world.armed, "a timer that was replaced is used");
        match world.notice {
            // The read takes the notice away.
            ClockNotice::Set => std::mem::replace(&mut world.notice, ClockNotice::Clean),
            other => other,
        }
    }
}

struct Bench {
    world: Rc<RefCell<World>>,
    evidence: RealtimeEvidence<Fake>,
    mirror: TraceMirror,
    reader: TraceMirrorReader,
}

impl Bench {
    fn new() -> Self {
        Self::with(|_| {})
    }

    /// A driver that starts in a world changed by `change`.
    fn with(change: impl FnOnce(&mut World)) -> Self {
        let mut world = World {
            now: BEGIN,
            offset: UNIX,
            notice: ClockNotice::Clean,
            reads_fail: false,
            arms_fail: false,
            pace: 1,
            set_at_arm: 0,
            notice_at_arm: false,
            armed: 0,
            truth: vec![(0, UNIX)],
        };
        change(&mut world);
        let world = Rc::new(RefCell::new(world));
        let mut mirror = trace_mirror(1, 1, 1, 4096).unwrap();
        let evidence = RealtimeEvidence::start(Fake(Rc::clone(&world)), DRIVER, &mut mirror);
        Self {
            world,
            evidence,
            reader: mirror.reader(),
            mirror,
        }
    }

    fn change(&mut self, change: impl FnOnce(&mut World)) {
        change(&mut self.world.borrow_mut());
    }

    /// `count` duty cycles, each `INTERVAL` after the one before.
    fn run(&mut self, count: u32) {
        for _ in 0..count {
            let now = {
                let mut world = self.world.borrow_mut();
                world.now += INTERVAL;
                world.now
            };
            self.evidence.measure(now, &mut self.mirror);
        }
    }

    fn end(&mut self) {
        let now = self.world.borrow().now;
        self.evidence.end(now, &mut self.mirror);
    }

    fn records(&self) -> Vec<NumberedRecord> {
        let mut records = Vec::new();
        let scan = self.reader.scan_evidence(&mut 0, u64::MAX, |record| {
            records.push(NumberedRecord {
                sequence: record.seq,
                record: RealtimeRecord::decode(record.words).unwrap(),
            });
        });
        assert_eq!((scan.overwritten, scan.stopped), (0, None));
        self.assert_true(&records);
        records
    }

    /// The records are one history as a consumer checks it, and what they say
    /// is true: each segment is of one true offset, within its uncertainty.
    fn assert_true(&self, records: &[NumberedRecord]) {
        let end = records.last().map(|numbered| span(&numbered.record).1);
        karyos_trace::clocks::realtime::RealtimeEvidence::new(RealtimeSnapshot {
            version: REALTIME_EVIDENCE_VERSION,
            instance: DRIVER,
            cursor: records.len() as u64,
            covered_to: end,
            collection: Collection::Running,
            records,
        })
        .unwrap();
        let truth = &self.world.borrow().truth;
        for numbered in records {
            let RealtimeRecord::Segment(calibration) = numbered.record else {
                continue;
            };
            let at = truth.partition_point(|(from, _)| *from <= calibration.valid_from);
            let offset = truth[at - 1].1;
            assert!(
                offset.abs_diff(calibration.offset) <= calibration.offset_uncertainty,
                "{calibration:?} is not {offset}"
            );
            assert!(
                truth
                    .get(at)
                    .is_none_or(|(from, _)| *from > calibration.valid_to),
                "{calibration:?} is over a clock set"
            );
        }
    }

    fn state(&self) -> Option<EvidenceState> {
        self.reader.evidence_state()
    }
}

fn span(record: &RealtimeRecord) -> (u64, u64) {
    match record {
        RealtimeRecord::Segment(calibration) => (calibration.valid_from, calibration.valid_to),
        RealtimeRecord::Gap { first, last, .. } => (*first, *last),
        other => panic!("{other:?}"),
    }
}

/// The records in short: the epoch of a segment or the reason of a gap.
fn short(records: &[NumberedRecord]) -> Vec<Result<u64, GapReason>> {
    records
        .iter()
        .map(|numbered| match numbered.record {
            RealtimeRecord::Segment(calibration) => Ok(calibration.to.epoch),
            RealtimeRecord::Gap { reason, .. } => Err(reason),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// About one segment a second, next to each other, in one epoch. The bracket
/// of a reading is 75 ns wide, and so is the uncertainty at most.
#[test]
fn segments_follow_each_other_about_each_second() {
    let mut bench = Bench::new();
    assert_eq!(bench.state(), Some(EvidenceState::Running));
    bench.run(100);
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1); 9]);
    for numbered in &records {
        let RealtimeRecord::Segment(calibration) = numbered.record else {
            panic!("{numbered:?}");
        };
        let length = calibration.valid_to - calibration.valid_from;
        assert!((LENGTH - INTERVAL..LENGTH + 2 * INTERVAL).contains(&length));
        assert!(calibration.offset_uncertainty <= 39, "{calibration:?}");
        assert_eq!(calibration.reference, calibration.valid_from);
    }
    // The first one begins at the second reading of the start.
    assert_eq!(span(&records[0].record).0, BEGIN + 2 * 95);
}

/// Each segment has the uncertainty of its own readings, not of better ones
/// before it.
#[test]
fn the_uncertainty_is_that_of_a_segments_own_readings() {
    let mut bench = Bench::new();
    bench.run(12);
    bench.change(|world| world.pace = 10);
    bench.run(30);
    let uncertainty = |numbered: &NumberedRecord| match numbered.record {
        RealtimeRecord::Segment(calibration) => calibration.offset_uncertainty,
        other => panic!("{other:?}"),
    };
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1); 4]);
    assert!(uncertainty(&records[0]) <= 39);
    assert!(uncertainty(&records[3]) > 300);
}

/// A detector that fails before it proved a nanosecond leaves no segment, and
/// the measurement goes on.
#[test]
fn a_notice_just_after_a_start_does_not_end_the_evidence() {
    for cycles in 0..4 {
        let mut bench = Bench::new();
        bench.run(cycles);
        bench.change(|world| world.set_with_notice(5));
        bench.run(15);
        assert_eq!(bench.state(), Some(EvidenceState::Running));
        let short = short(&bench.records());
        let gap = short
            .iter()
            .position(|one| *one == Err(GapReason::ClockSet));
        assert_eq!(gap, Some(usize::from(cycles > 1)), "{cycles} {short:?}");
        assert!(short.last().unwrap().is_ok());
    }
}

/// Clocks that stand still while the detector starts again: it starts later,
/// and no record is over another.
#[test]
fn a_start_in_the_nanosecond_of_the_last_record_is_tried_again() {
    let mut bench = Bench::with(|world| world.pace = 0);
    for _ in 0..25 {
        bench.change(|world| world.set_with_notice(1));
        bench.run(1);
        let _ = bench.records();
    }
    bench.run(15);
    assert_eq!(bench.state(), Some(EvidenceState::Running));
    let short = short(&bench.records());
    assert!(short.len() > 3, "{short:?}");
    assert!(short.last().unwrap().is_ok());
}

/// A gap takes a nanosecond at least, or two epochs would follow each other
/// without one.
#[test]
fn a_detector_starts_only_after_a_nanosecond_of_the_gap() {
    let mut bench = Bench::with(|world| world.pace = 0);
    let now = bench.world.borrow().now;
    for (next, started) in [(now + 1, false), (now, false), (now - 1, true)] {
        bench.evidence.next = Some(next);
        assert_eq!(bench.evidence.begin().is_ok(), started, "{next}");
    }
}

/// A notice between the arming and the second reading: the detector does not
/// start on it.
#[test]
fn a_detector_with_a_notice_does_not_start() {
    let mut bench = Bench::new();
    bench.change(|world| world.notice_at_arm = true);
    assert_eq!(
        bench.evidence.begin(),
        Err(Failure::Unproved(GapReason::ClockSet))
    );
    assert_eq!(bench.evidence.begin(), Ok(()));
}

/// A measure before its time reads nothing.
#[test]
fn the_clocks_are_read_only_when_it_is_time() {
    let mut bench = Bench::new();
    bench.run(1);
    let before = bench.world.borrow().now;
    for now in [before - 95, before, before + INTERVAL - 1000] {
        bench.evidence.measure(now, &mut bench.mirror);
    }
    assert_eq!(bench.world.borrow().now, before);
}

/// The record in work ends at its last counted reading, no segment is over the
/// set, and what follows is of a new timer and a new epoch.
#[test]
fn a_clock_set_is_a_gap_and_a_new_epoch() {
    let mut bench = Bench::new();
    bench.run(15);
    let armed = bench.world.borrow().armed;
    bench.change(|world| world.set_with_notice(-7));
    let set = bench.world.borrow().now;
    bench.run(15);
    let records = bench.records();
    assert_eq!(
        short(&records),
        [Ok(1), Ok(1), Err(GapReason::ClockSet), Ok(2)]
    );
    // The reading before the set does not count: no later check confirmed it.
    let (first, last) = span(&records[2].record);
    assert!(first < set - INTERVAL + 200 && set < last);
    assert_eq!(bench.world.borrow().armed, armed + 1);
}

/// Without a notice, a step wider than the brackets shows as an offset that
/// does not fit.
#[test]
fn a_step_without_a_notice_is_a_discontinuity() {
    let mut bench = Bench::new();
    bench.run(15);
    bench.change(|world| world.set(1_000));
    bench.run(15);
    assert_eq!(
        short(&bench.records()),
        [Ok(1), Ok(1), Err(GapReason::Discontinuity), Ok(2)]
    );
}

/// The set between two segments is not missed either: a reading is compared
/// with those of the segment that the one before it ended.
#[test]
fn a_step_just_after_a_segment_was_written_is_a_discontinuity() {
    for cycles in 9..15 {
        let mut bench = Bench::new();
        bench.run(cycles);
        bench.change(|world| world.set(-1_000));
        bench.run(20);
        let short = short(&bench.records());
        assert!(short.contains(&Err(GapReason::Discontinuity)), "{cycles}");
    }
}

/// A conductor that was held up still counts its late reading, because the
/// notice would have stayed.
#[test]
fn a_late_reading_without_a_notice_counts() {
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| world.now += 60 * LENGTH);
    bench.run(3);
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1)]);
    let (first, last) = span(&records[0].record);
    assert!(last - first > 60 * LENGTH);
}

/// And a set while it was held up is found late.
#[test]
fn a_set_while_the_conductor_was_held_up_is_a_gap() {
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| {
        world.now += 30 * LENGTH;
        world.set_with_notice(3);
        world.now += 30 * LENGTH;
    });
    bench.run(12);
    assert_eq!(
        short(&bench.records()),
        [Ok(1), Err(GapReason::ClockSet), Ok(2)]
    );
}

#[test]
fn a_failed_reading_and_an_expired_timer_are_gaps_with_their_reasons() {
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| world.reads_fail = true);
    bench.run(3);
    bench.change(|world| world.reads_fail = false);
    bench.run(5);
    bench.change(|world| world.notice = ClockNotice::Failed);
    bench.run(12);
    assert_eq!(
        short(&bench.records()),
        [
            Ok(1),
            Err(GapReason::ReadFailed),
            Ok(2),
            Err(GapReason::DetectorFailed),
            Ok(3)
        ]
    );
}

/// A start whose two readings fit no one offset is none: the time until the
/// next one belongs to the gap.
#[test]
fn a_set_while_the_detector_starts_again_goes_on_with_the_gap() {
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| {
        world.set_with_notice(500);
        world.set_at_arm = 1_000;
    });
    bench.run(1);
    let failed = bench.world.borrow().now;
    bench.run(15);
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1), Err(GapReason::ClockSet), Ok(2)]);
    assert!(span(&records[1].record).1 > failed + INTERVAL);
}

/// A timer that cannot be armed again gives a gap about each second, so that
/// the evidence moves on, and it is tried again each time.
#[test]
fn a_detector_that_does_not_come_back_is_a_gap_each_second() {
    let mut bench = Bench::new();
    bench.run(15);
    bench.change(|world| {
        world.set_with_notice(0);
        world.arms_fail = true;
    });
    bench.run(35);
    let records = bench.records();
    let failed = Err(GapReason::DetectorFailed);
    assert_eq!(
        short(&records),
        [Ok(1), Ok(1), Err(GapReason::ClockSet), failed, failed]
    );
    let covered = span(&records[4].record).1;
    assert!(bench.world.borrow().now - covered < LENGTH);
    bench.change(|world| world.arms_fail = false);
    bench.run(15);
    let records = bench.records();
    assert_eq!(short(&records)[5..], [failed, Ok(2)]);
}

/// A notice at every check: no reading ever counts, and the gap is stated all
/// the same.
#[test]
fn a_clock_that_is_set_all_the_time_is_a_gap_each_second() {
    let mut bench = Bench::new();
    for _ in 0..40 {
        bench.change(|world| world.set_with_notice(1));
        bench.run(1);
    }
    let records = bench.records();
    assert_eq!(short(&records), [Err(GapReason::ClockSet); 4]);
    // Nothing is said of the time before the first reading.
    assert!(span(&records[0].record).0 >= BEGIN);
}

/// Without a timer at the start there are no records and no second try.
#[test]
fn a_driver_that_gets_no_timer_at_its_start_writes_nothing() {
    let mut bench = Bench::with(|world| world.arms_fail = true);
    assert_eq!(bench.state(), Some(EvidenceState::NoDetector));
    bench.change(|world| world.arms_fail = false);
    bench.run(30);
    bench.end();
    assert_eq!(bench.records(), []);
    assert_eq!(bench.state(), Some(EvidenceState::NoDetector));
    assert_eq!(bench.world.borrow().armed, 0);
}

/// Any other failure at the start is tried again.
#[test]
fn a_start_that_proves_nothing_is_tried_again() {
    let mut bench = Bench::with(|world| world.set_at_arm = 1_000);
    assert_eq!(bench.state(), Some(EvidenceState::Running));
    bench.run(15);
    assert_eq!(
        short(&bench.records()),
        [Err(GapReason::Discontinuity), Ok(1)]
    );
    // The start alone has no time for a gap: the first cycle has.
    let mut bench = Bench::with(|world| world.reads_fail = true);
    assert_eq!(bench.state(), Some(EvidenceState::Running));
    bench.change(|world| world.reads_fail = false);
    bench.run(15);
    assert_eq!(short(&bench.records()), [Ok(1)]);
}

/// Readings that fail for long: the gap is stated about each second by the
/// time of the driver's cycles, and what follows is a new epoch.
#[test]
fn readings_that_keep_failing_are_a_gap_each_second() {
    let failed = Err(GapReason::ReadFailed);
    let mut bench = Bench::new();
    bench.run(15);
    bench.change(|world| world.reads_fail = true);
    for cycle in 1..=50 {
        bench.run(1);
        let covered = span(&bench.records().last().unwrap().record).1;
        let now = bench.world.borrow().now;
        assert!(now - covered <= LENGTH + INTERVAL, "{cycle}");
    }
    let records = bench.records();
    assert_eq!(short(&records)[..2], [Ok(1); 2]);
    assert_eq!(short(&records)[2..], [failed; 5]);
    bench.change(|world| world.reads_fail = false);
    bench.run(15);
    assert_eq!(short(&bench.records())[7..], [failed, Ok(2)]);

    // Up to the close.
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| world.reads_fail = true);
    bench.run(50);
    let now = bench.world.borrow().now + 7;
    bench.evidence.end(now, &mut bench.mirror);
    let records = bench.records();
    assert_eq!(short(&records)[0], Ok(1));
    assert_eq!(short(&records)[1..], [failed; 6]);
    assert_eq!(span(&records[6].record).1, now);
    assert_eq!(bench.state(), Some(EvidenceState::Ended));

    // From the start on, and never a reading.
    let mut bench = Bench::with(|world| world.reads_fail = true);
    bench.run(50);
    let records = bench.records();
    assert_eq!(short(&records), [failed; 4]);
    assert_eq!(span(&records[0].record).0, BEGIN + 95 + INTERVAL);
}

/// The end writes what is proved by then, before it states the end.
#[test]
fn the_end_writes_what_is_proved_and_then_says_so() {
    let mut bench = Bench::new();
    bench.run(15);
    let before = bench.world.borrow().now;
    bench.end();
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1), Ok(1)]);
    assert!(before - span(&records[1].record).1 < 200);
    assert_eq!(bench.state(), Some(EvidenceState::Ended));
    bench.run(30);
    assert_eq!(bench.records(), records);

    // In a gap, the gap.
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| {
        world.set_with_notice(9);
        world.arms_fail = true;
    });
    bench.run(3);
    bench.end();
    assert_eq!(short(&bench.records()), [Ok(1), Err(GapReason::ClockSet)]);
}

/// The clock of a reading is cut to whole nanoseconds: whatever was cut, the
/// true offset is within.
#[test]
fn an_offset_is_within_its_uncertainty_after_rounding() {
    let reading = Reading::new((1_000, 5_000, 1_000)).unwrap();
    assert_eq!(
        reading.offsets,
        Offsets {
            low: 3_999,
            high: 4_001
        }
    );
    assert_eq!(reading.offsets.middle(), Some((4_000, 1)));
    for (low, high, middle) in [
        (4, 7, (5, 2)),
        (-7, -4, (-6, 2)),
        (3, 3, (3, 0)),
        (i64::MIN, i64::MAX, (-1, 1 << 63)),
    ] {
        assert_eq!(Offsets { low, high }.middle(), Some(middle));
    }
    // Times that go back, and an offset that no record can hold.
    assert_eq!(Reading::new((2, 5, 1)), None);
    assert_eq!(Reading::new((0, u64::MAX, 1)), None);
    let one = Offsets { low: 1, high: 5 };
    assert_eq!(
        one.meet(Offsets { low: 5, high: 9 }),
        Some(Offsets { low: 5, high: 5 })
    );
    assert_eq!(one.meet(Offsets { low: 6, high: 9 }), None);
}

/// Monotonic times that go back are no evidence.
#[test]
fn a_monotonic_clock_that_goes_back_is_a_failed_reading() {
    let mut bench = Bench::new();
    bench.run(5);
    let mut world = bench.world.borrow_mut();
    world.now -= 3 * INTERVAL;
    drop(world);
    bench.run(20);
    assert_eq!(
        short(&bench.records())[..2],
        [Ok(1), Err(GapReason::ReadFailed)]
    );

    // An end before the clock is back where it was: the time that was read
    // already is still stated.
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| world.now -= 3 * INTERVAL);
    bench.end();
    assert_eq!(short(&bench.records()), [Ok(1), Err(GapReason::ReadFailed)]);
}

/// A reading below the time of its own cycle is none, although it is above the
/// reading before: the time that the cycle gave is still stated.
#[test]
fn a_reading_before_the_time_of_its_cycle_is_a_failed_reading() {
    let mut bench = Bench::new();
    bench.run(5);
    bench.change(|world| world.now += INTERVAL / 2);
    let now = bench.world.borrow().now + INTERVAL / 2;
    bench.evidence.measure(now, &mut bench.mirror);
    bench.evidence.end(now, &mut bench.mirror);
    let records = bench.records();
    assert_eq!(short(&records), [Ok(1), Err(GapReason::ReadFailed)]);
    assert_eq!(span(&records[1].record).1, now);
}

#[test]
fn a_measure_allocates_nothing() {
    let mut bench = Bench::new();
    let ((), count) = karyos_sys::alloc_count::count(|| {
        bench.run(25);
        bench.change(|world| world.notice = ClockNotice::Set);
        bench.run(25);
    });
    assert_eq!(count, 0);
    assert!(bench.records().len() > 4);
}

/// The same number as `karyos-archive`'s `boot_epoch`, whose test has the same
/// identities.
#[test]
fn the_host_hash_is_that_of_adr_0117() {
    let boot = *b"0e0b5b5e-2d0d-4d4e-9c3a-6b1f5e8a7c21";
    assert_eq!(hash(&boot, 4_026_531_834), 7_648_308_963_783_703_144);
    assert_eq!(
        host_hash() == 0,
        karyos_sys::host_clock::time_identity().is_err()
    );
}

/// On this host, with its own clocks and kernel.
#[cfg(target_os = "linux")]
#[test]
fn this_hosts_clocks_give_a_segment() {
    let mut mirror = trace_mirror(1, 1, 1, 8).unwrap();
    let mut evidence = RealtimeEvidence::start(SystemHost, DRIVER, &mut mirror);
    let reader = mirror.reader();
    assert_eq!(reader.evidence_state(), Some(EvidenceState::Running));
    for _ in 0..3 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        evidence.step(karyos_sys::host_clock::host_monotonic_ns(), &mut mirror);
    }
    evidence.end(karyos_sys::host_clock::host_monotonic_ns(), &mut mirror);
    let mut records = Vec::new();
    reader.scan_evidence(&mut 0, u64::MAX, |record| {
        records.push(RealtimeRecord::decode(record.words).unwrap());
    });
    let [RealtimeRecord::Segment(calibration)] = records[..] else {
        panic!("{records:?}");
    };
    assert!(calibration.offset > 1_577_836_800_000_000_000 - i64::from(u32::MAX) * 1_000_000);
    assert_eq!(reader.evidence_state(), Some(EvidenceState::Ended));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn another_platform_is_unsupported_and_writes_nothing() {
    let mut mirror = trace_mirror(1, 1, 1, 8).unwrap();
    let mut evidence = RealtimeEvidence::start(SystemHost, DRIVER, &mut mirror);
    evidence.measure(u64::MAX, &mut mirror);
    evidence.end(karyos_sys::host_clock::host_monotonic_ns(), &mut mirror);
    let reader = mirror.reader();
    assert_eq!(reader.evidence_state(), Some(EvidenceState::Unsupported));
    assert_eq!(reader.evidence_bounds().unwrap().next, 0);
}

#[derive(Debug, Clone, Copy)]
enum Event {
    Run(u32),
    Hold(u64),
    Set(i64),
    SetUnseen(i64),
    SetAtArm(i64),
    Expire,
    Reads(bool),
    Arms(bool),
    Pace(u64),
}

fn event() -> impl Strategy<Value = Event> {
    // A set without a notice that is within the brackets cannot be found: the
    // assumption of ADR-0153 leaves it out, and so does this.
    let wide = prop_oneof![200i64..1_000_000_000, -1_000_000_000i64..-200];
    prop_oneof![
        8 => (1u32..25).prop_map(Event::Run),
        1 => (0u64..5_000_000_000).prop_map(Event::Hold),
        2 => (-300i64..300).prop_map(Event::Set),
        1 => wide.clone().prop_map(Event::SetUnseen),
        1 => wide.prop_map(Event::SetAtArm),
        1 => Just(Event::Expire),
        1 => any::<bool>().prop_map(Event::Reads),
        1 => any::<bool>().prop_map(Event::Arms),
        1 => (0u64..3).prop_map(Event::Pace),
    ]
}

proptest! {
    /// Whatever happens to the clocks and the detector, the records are one
    /// history, no segment is over a clock set, and each states the true
    /// offset (`Bench::records`).
    #[test]
    fn whatever_happens_the_records_are_true(events in prop::collection::vec(event(), 1..30)) {
        let mut bench = Bench::new();
        for event in events {
            match event {
                Event::Run(count) => bench.run(count),
                Event::Hold(time) => bench.change(|world| world.now += time),
                Event::Set(step) => bench.change(|world| world.set_with_notice(step)),
                Event::SetUnseen(step) => {
                    // Alone between two readings: two that undo each other
                    // cannot be found.
                    bench.run(1);
                    bench.change(|world| world.set(step));
                    bench.run(1);
                }
                Event::SetAtArm(step) => bench.change(|world| world.set_at_arm = step),
                Event::Expire => bench.change(|world| world.notice = ClockNotice::Failed),
                Event::Reads(work) => bench.change(|world| world.reads_fail = !work),
                Event::Arms(work) => bench.change(|world| world.arms_fail = !work),
                Event::Pace(pace) => bench.change(|world| world.pace = pace),
            }
        }
        prop_assert_eq!(bench.state(), Some(EvidenceState::Running));
        // Whatever still fails, the records follow the time.
        bench.run(20);
        let covered = span(&bench.records().last().unwrap().record).1;
        prop_assert!(bench.world.borrow().now - covered <= LENGTH + 3 * INTERVAL);
        bench.end();
        let _ = bench.records();
    }
}
