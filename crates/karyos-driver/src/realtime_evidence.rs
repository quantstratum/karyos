// SPDX-License-Identifier: Apache-2.0

//! The realtime evidence of trace times (ADR-0153; `quantstratum-docs:
//! karyos/design/trace-clocks.md`, "Realtime evidence"): the conductor
//! measures its `CLOCK_MONOTONIC` against `CLOCK_REALTIME` and states the past
//! in records of `karyos_protocol::realtime`, each once, never changed.
//!
//! - **Reading.** Every [`INTERVAL`] it reads both clocks and then checks the
//!   kernel's notice of a clock set. A reading counts only once the check
//!   after the next one is clean and one offset fits that one too, so
//!   a record states only what a later check confirmed. A late reading counts
//!   as well: the notice stays until it is read.
//! - **Segments** of about [`LENGTH`] follow each other. The offsets that fit
//!   all counted readings of a segment are its uncertainty.
//! - **Gaps.** A notice, a reading that no offset fits, one whose times go
//!   back or do not fit their words, or a failed detector ends the segment at
//!   its last counted reading. The gap goes on until a reading of a newly
//!   started detector counts; one that lasts is written about each
//!   [`LENGTH`], by the time of the driver's cycles, so that a consumer sees
//!   it also when no reading succeeds. The realtime epoch after it is a new
//!   one.
//! - **Starting the detector.** Read the clocks, create and arm a new timer,
//!   read the clocks again, check the timer. If it is clean and one offset fits
//!   both, the second reading is the first that can count.
//!
//! The evidence assumes that no clock is set while the detector starts, and
//! that afterwards the kernel's notice of a clock set runs before the next
//! check, while the set still holds. A set outside of that can escape
//! detection.
//!
//! Off Linux the collection is `unsupported`, and without a timer at the
//! driver's start it is `no detector`: in both there are no records.

use karyos_protocol::realtime::{DriverRecord, GapReason, RECORD_WORDS};
use karyos_sys::clock_notice::ClockNotice;
use karyos_sys::trace_mirror::{EvidenceState, TraceMirror};

#[cfg(test)]
mod tests;

/// Nanoseconds between two readings.
const INTERVAL: u64 = 100_000_000;
/// Nanoseconds after which a segment is written, and a gap that lasts. The
/// record comes with the reading that confirms the last one in it.
const LENGTH: u64 = 1_000_000_000;

// The records fill a slot of the mirror's section.
const _: () = assert!(RECORD_WORDS == karyos_sys::trace_mirror::EVIDENCE_WORDS);

/// The hash of the host's boot and time namespace, as ADR-0117 (point 3)
/// derives it: the first 8 bytes, little-endian, of SHA-256 over the boot id's
/// 36 characters and the namespace's inode in 8 bytes, with 0 replaced by 1;
/// 0 when either cannot be read. `karyos-archive` computes the same for the
/// clocks it declares.
pub(crate) fn host_hash() -> u64 {
    karyos_sys::host_clock::time_identity().map_or(0, |(boot, namespace)| hash(&boot, namespace))
}

fn hash(boot: &[u8; 36], namespace: u64) -> u64 {
    use sha2::Digest as _;
    let digest: [u8; 32] = sha2::Sha256::new()
        .chain_update(boot)
        .chain_update(namespace.to_le_bytes())
        .finalize()
        .into();
    digest
        .first_chunk()
        .map_or(0, |first| u64::from_le_bytes(*first).max(1))
}

/// The host's clocks and its notice of a clock set.
pub(crate) trait Host {
    /// An armed detector.
    type Timer: std::fmt::Debug;
    /// Whether the platform can give the evidence.
    const SUPPORTED: bool;
    /// `CLOCK_MONOTONIC`, `CLOCK_REALTIME` and `CLOCK_MONOTONIC` again.
    fn read(&mut self) -> Option<(u64, u64, u64)>;
    /// A new detector, armed.
    fn arm(&mut self) -> Option<Self::Timer>;
    /// What `timer` found since it was armed.
    fn check(&mut self, timer: &Self::Timer) -> ClockNotice;
}

/// The clocks of this host. Under Miri they give no evidence, as off Linux:
/// its isolation ends the process at the first reading of the realtime clock.
#[derive(Debug, Default)]
pub(crate) struct SystemHost;

#[cfg(all(target_os = "linux", not(miri)))]
impl Host for SystemHost {
    type Timer = karyos_sys::clock_notice::ClockSetTimer;
    const SUPPORTED: bool = true;

    fn read(&mut self) -> Option<(u64, u64, u64)> {
        karyos_sys::host_clock::monotonic_realtime_paired_read()
    }

    fn arm(&mut self) -> Option<Self::Timer> {
        karyos_sys::clock_notice::ClockSetTimer::arm().ok()
    }

    fn check(&mut self, timer: &Self::Timer) -> ClockNotice {
        timer.check()
    }
}

#[cfg(any(not(target_os = "linux"), miri))]
impl Host for SystemHost {
    type Timer = ();
    const SUPPORTED: bool = false;

    fn read(&mut self) -> Option<(u64, u64, u64)> {
        None
    }

    fn arm(&mut self) -> Option<Self::Timer> {
        None
    }

    fn check(&mut self, (): &Self::Timer) -> ClockNotice {
        ClockNotice::Failed
    }
}

/// The offsets from the monotonic to the realtime clock that fit some
/// readings, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Offsets {
    low: i64,
    high: i64,
}

impl Offsets {
    /// Those that fit both; `None` when none does.
    fn meet(self, other: Self) -> Option<Self> {
        let met = Self {
            low: self.low.max(other.low),
            high: self.high.min(other.high),
        };
        (met.low <= met.high).then_some(met)
    }

    /// The offset in the middle and its uncertainty, which reaches both ends.
    fn middle(self) -> Option<(i64, u64)> {
        let half = i64::try_from(self.high.abs_diff(self.low) / 2).ok()?;
        let offset = self.low.checked_add(half)?;
        Some((offset, self.high.abs_diff(offset)))
    }
}

/// One reading of the clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reading {
    /// The monotonic times around that of the realtime clock.
    before: u64,
    after: u64,
    offsets: Offsets,
}

impl Reading {
    /// Each time is cut to whole nanoseconds, so the offset can be almost 1 ns
    /// outside of their differences on either side.
    fn new((before, realtime, after): (u64, u64, u64)) -> Option<Self> {
        if after < before {
            return None;
        }
        let offset = |monotonic: u64, cut: i128| {
            i64::try_from(i128::from(realtime) - i128::from(monotonic) + cut).ok()
        };
        Some(Self {
            before,
            after,
            offsets: Offsets {
                low: offset(after, -1)?,
                high: offset(before, 1)?,
            },
        })
    }
}

/// Why a detector did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The kernel gave no timer.
    NoTimer,
    Unproved(GapReason),
}

impl From<GapReason> for Failure {
    fn from(reason: GapReason) -> Self {
        Self::Unproved(reason)
    }
}

impl Failure {
    const fn reason(self) -> GapReason {
        match self {
            Self::NoTimer => GapReason::DetectorFailed,
            Self::Unproved(reason) => reason,
        }
    }
}

/// The counted readings of a segment that is not written yet.
#[derive(Debug, Clone, Copy)]
struct Counted {
    /// The last nanosecond they prove.
    last: u64,
    offsets: Offsets,
}

/// A running detector.
#[derive(Debug)]
struct Watch<T> {
    timer: T,
    /// The last reading, which does not count yet.
    pending: Reading,
    /// Whether none of its readings has counted yet.
    fresh: bool,
    counted: Option<Counted>,
}

/// The measurement, between two readings.
#[derive(Debug)]
pub(crate) struct RealtimeEvidence<H: Host = SystemHost> {
    host: H,
    driver: [u64; 2],
    /// Whether there is anything more to measure.
    running: bool,
    /// The host time of the last measure.
    measured: Option<u64>,
    watch: Option<Watch<H::Timer>>,
    /// The first nanosecond that no record states; `None` until a reading
    /// says from when on the driver can state anything.
    next: Option<u64>,
    /// Why nothing is proved from `next` on, while no detector's reading
    /// counts.
    gap: Option<GapReason>,
    /// The latest monotonic time known: of a reading or of a cycle.
    seen: u64,
    /// The realtime epoch of the readings that count.
    epoch: u64,
}

impl<H: Host> RealtimeEvidence<H> {
    /// Starts to measure for driver `driver` and states the collection in
    /// `mirror`.
    pub(crate) fn start(host: H, driver: [u64; 2], mirror: &mut TraceMirror) -> Self {
        let mut evidence = Self {
            host,
            driver,
            running: false,
            measured: None,
            watch: None,
            next: None,
            gap: None,
            seen: 0,
            epoch: 0,
        };
        let state = if H::SUPPORTED {
            match evidence.begin() {
                Err(Failure::NoTimer) => EvidenceState::NoDetector,
                started => {
                    evidence.running = true;
                    if let Err(failure) = started {
                        evidence.not_started(failure.reason(), mirror);
                    }
                    EvidenceState::Running
                }
            }
        } else {
            EvidenceState::Unsupported
        };
        mirror.set_evidence_state(state);
        evidence
    }

    /// Reads the clocks if it is time to, and writes what is proved then.
    /// `now` is the host's monotonic time. It allocates nothing.
    pub(crate) fn measure(&mut self, now: u64, mirror: &mut TraceMirror) {
        let early = self
            .measured
            .and_then(|last| now.checked_sub(last))
            .is_some_and(|since| since < INTERVAL);
        if !self.running || early {
            return;
        }
        self.measured = Some(now);
        self.step(now, mirror);
    }

    /// Ends the collection at `now`, the host's monotonic time: one more
    /// reading, then what is proved by then, then the state. Nothing follows.
    pub(crate) fn end(&mut self, now: u64, mirror: &mut TraceMirror) {
        if !self.running {
            return;
        }
        self.step(now, mirror);
        self.running = false;
        if let Some(counted) = self.watch.take().and_then(|watch| watch.counted) {
            self.write_segment(counted, mirror);
        }
        self.write_gap(self.seen, mirror);
        mirror.set_evidence_state(EvidenceState::Ended);
    }

    /// One reading at `now`. A gap goes on with that time also when no reading
    /// succeeds.
    fn step(&mut self, now: u64, mirror: &mut TraceMirror) {
        self.seen = self.seen.max(now);
        if let Some(watch) = self.watch.take() {
            let fresh = watch.fresh;
            let Err(reason) = self.observe(watch, mirror) else {
                return;
            };
            self.gap.get_or_insert(reason);
            if fresh {
                self.write_lasting(reason, mirror);
            }
        }
        if let Err(failure) = self.begin() {
            self.not_started(failure.reason(), mirror);
        }
    }

    /// The detector did not start: nothing is proved, from the first reading
    /// on if there is no record yet.
    fn not_started(&mut self, reason: GapReason, mirror: &mut TraceMirror) {
        self.gap.get_or_insert(reason);
        if self.seen != 0 {
            self.next.get_or_insert(self.seen);
        }
        self.write_lasting(reason, mirror);
    }

    /// Writes a gap that lasts before it ends. What follows it has the reason
    /// of the latest failure.
    fn write_lasting(&mut self, latest: GapReason, mirror: &mut TraceMirror) {
        if self
            .next
            .and_then(|next| self.seen.checked_sub(next))
            .is_some_and(|length| length >= LENGTH)
        {
            self.write_gap(self.seen, mirror);
            self.gap = Some(latest);
        }
    }

    /// Writes that nothing is proved up to `last`, if a gap is open and has
    /// begun by then.
    fn write_gap(&mut self, last: u64, mirror: &mut TraceMirror) {
        if let (Some(reason), Some(first)) = (self.gap, self.next)
            && first <= last
        {
            let gap = DriverRecord::Gap {
                first,
                last,
                reason,
            };
            self.write(&gap, last, mirror);
        }
    }

    /// Writes one calibration from the first nanosecond that is not stated yet
    /// to the last one that `counted` proves, if there is one.
    fn write_segment(&mut self, counted: Counted, mirror: &mut TraceMirror) {
        if let (Some(first), Some((offset, offset_uncertainty))) =
            (self.next, counted.offsets.middle())
            && first <= counted.last
        {
            let segment = DriverRecord::Segment {
                driver: self.driver,
                epoch: self.epoch,
                first,
                last: counted.last,
                offset,
                offset_uncertainty,
            };
            self.write(&segment, counted.last, mirror);
        }
    }

    /// Writes `record`, which ends at `last`. If it cannot be written, or no
    /// time is left after it, the collection ends: a record never leaves a hole
    /// to the one before it.
    fn write(&mut self, record: &DriverRecord, last: u64, mirror: &mut TraceMirror) {
        let written = record
            .encode()
            .and_then(|words| mirror.append_evidence(&words));
        if let (Some(_), Some(next)) = (written, last.checked_add(1)) {
            self.next = Some(next);
        } else {
            self.running = false;
            mirror.set_evidence_state(EvidenceState::Ended);
        }
    }

    /// Reads the clocks, and counts the reading before if this one confirms
    /// it. Otherwise writes the segment up to the last counted reading and says
    /// why the detector must start again.
    fn observe(
        &mut self,
        mut watch: Watch<H::Timer>,
        mirror: &mut TraceMirror,
    ) -> Result<(), GapReason> {
        let (reading, offsets) = match self.confirm(&watch) {
            Ok(confirmed) => confirmed,
            Err(reason) => {
                if let Some(counted) = watch.counted {
                    self.write_segment(counted, mirror);
                }
                // Without a record yet, the first reading of the detector is
                // where the gap begins.
                self.next.get_or_insert(watch.pending.after);
                return Err(reason);
            }
        };
        if watch.fresh {
            // The first reading of this detector counts: the gap ends just
            // before it, and its epoch is a new one.
            self.epoch = self.epoch.checked_add(1).ok_or(GapReason::DetectorFailed)?;
            if let Some(last) = watch.pending.after.checked_sub(1) {
                self.write_gap(last, mirror);
            }
            self.gap = None;
            self.next = Some(watch.pending.after);
            watch.fresh = false;
        }
        let counted = Counted {
            last: watch.pending.before,
            offsets,
        };
        let length = self
            .next
            .and_then(|next| counted.last.checked_sub(next))
            .unwrap_or(0);
        watch.counted = Some(counted);
        if length >= LENGTH {
            self.write_segment(counted, mirror);
            watch.counted = None;
        }
        watch.pending = reading;
        self.watch = Some(watch);
        Ok(())
    }

    /// The next reading, and the offsets that fit the counted readings and
    /// the pending one, which this one confirms.
    fn confirm(&mut self, watch: &Watch<H::Timer>) -> Result<(Reading, Offsets), GapReason> {
        let reading = self.read().ok_or(GapReason::ReadFailed)?;
        self.no_notice(&watch.timer)?;
        let pending = watch.pending.offsets;
        let offsets = watch
            .counted
            .map_or(Some(pending), |counted| counted.offsets.meet(pending))
            .ok_or(GapReason::Discontinuity)?;
        offsets
            .meet(reading.offsets)
            .ok_or(GapReason::Discontinuity)?;
        Ok((reading, offsets))
    }

    /// Starts a new detector. The reading after its arming is the first that
    /// can count.
    fn begin(&mut self) -> Result<(), Failure> {
        let earlier = self.read().ok_or(GapReason::ReadFailed)?;
        let timer = self.host.arm().ok_or(Failure::NoTimer)?;
        let pending = self.read().ok_or(GapReason::ReadFailed)?;
        self.no_notice(&timer)?;
        earlier
            .offsets
            .meet(pending.offsets)
            .ok_or(GapReason::Discontinuity)?;
        // The gap before it takes a nanosecond at least.
        if self.next.is_some_and(|next| pending.after <= next) {
            return Err(GapReason::ReadFailed.into());
        }
        self.watch = Some(Watch {
            timer,
            pending,
            fresh: true,
            counted: None,
        });
        Ok(())
    }

    fn no_notice(&mut self, timer: &H::Timer) -> Result<(), GapReason> {
        match self.host.check(timer) {
            ClockNotice::Clean => Ok(()),
            ClockNotice::Set => Err(GapReason::ClockSet),
            ClockNotice::Failed => Err(GapReason::DetectorFailed),
        }
    }

    /// A reading that is not before the latest time known, of a reading or of
    /// the cycle: `seen` never goes down.
    fn read(&mut self) -> Option<Reading> {
        let reading = Reading::new(self.host.read()?)?;
        if reading.before < self.seen {
            return None;
        }
        self.seen = reading.after;
        Some(reading)
    }
}
