// SPDX-License-Identifier: Apache-2.0

//! How often the acknowledgement of a close finds the cell of a sender in the
//! middle of a publication (`karyos-bench fanout-cell`): one thread publishes an
//! [`Applied`] at a fixed pace while another reads it.
//!
//! **When a read begins.** Time is cut into slots of [`Config::read_period_ns`], and
//! each slot has one instant at which a read is due. Where it lies in the slot is a
//! function of the seed and of the number of the slot alone, whatever the reads
//! before it did. A read whose instant passed while the reader was still busy is
//! skipped and counted: `completed` and `skipped` add up to the slots. Slow reads
//! skip more, so many skipped ones mean that the others are no fair sample. A read
//! can also begin late, for example because its thread was not running. It stays in
//! the sample; how late they were is recorded, with the number of those that were
//! later than [`LATE`].
//!
//! **What the writer did.** All slots of the reads together are the window. The writer
//! has slots in the same window, each with its instant in the middle, and prepares the
//! rows before it. At the begin of the window no publication is due, so the writer has
//! half a slot to take notice of it. A publication counts as made if it was complete before the end of
//! the window. Every other slot was skipped, also if the writer never ran. The first
//! publication, which the reads wait for, is made before the window and has no slot.
//!
//! **What is counted.** The driver makes [`ACK_READ_ATTEMPTS`] attempts, one after
//! the other, and then reports the sender as pending. `without_value` counts those
//! reads. It is the part of the pending answers that comes from the cell: a sender
//! that has not applied the close is pending too, and nothing here says how often.
//!
//! **What is timed.** The probe goes on after those attempts until it gets a value or
//! until [`GIVE_UP`]. A read that gave up has no time until a value: it is counted
//! and is in none of the two times below, which are those of the other reads only.
//!
//! - *Until a snapshot*: from the first attempt to the one that got the words.
//! - *Until the rows*: from before the room for the copy is made to the decoded rows,
//!   as the driver does all of it.
//!
//! With destinations the cell has its rows (ADR-0151): the served ones, of which
//! each publication changes [`Config::changed`], and as many ended ones. Without, it
//! is read by [`AppliedEpoch::try_read`], as the driver does. That one does not say
//! why it got nothing.

use std::fmt;
use std::hint::{black_box, spin_loop};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use karyos_driver::guard_ack::ACK_READ_ATTEMPTS;
use karyos_sys::applied_epoch::{
    Applied, AppliedEpoch, CopiedRows, MembershipError, MembershipId, MembershipRow, Memberships,
    ProvenRun, Unread,
};
use karyos_sys::frame::Lane;

use super::{COMMIT, Quantiles};
use crate::env::Labels;
use crate::soak::oracle::SplitMix64;
use crate::wire::stage::BUILD;
use crate::workloads::{BenchError, error};

/// What no probe establishes, printed with each one.
pub const LIMITS: &str = "no performance target is decided: two threads share one host and its \
cores, one of them publishes without a pause but for the period, and no sender does its work";

/// When a read stops to wait for a value. The clock is asked after each failed
/// attempt from the last one of the driver on, so it can take a little longer.
pub const GIVE_UP: Duration = Duration::from_millis(1);

/// A read or a publication that begins this long after its instant is counted as
/// late.
pub const LATE: Duration = Duration::from_micros(1);

/// One probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Slots for one read each, of up to [`ACK_READ_ATTEMPTS`] attempts and then of
    /// more.
    pub reads: u64,
    /// Nanoseconds of a slot; at least 1.
    pub read_period_ns: u64,
    /// What the instants of the reads are drawn from.
    pub seed: u64,
    /// Nanoseconds from one publication to the next; 0 for one after the other.
    pub period_ns: u64,
    /// Destinations of the sender; 0 for a cell without rows.
    pub destinations: u8,
    /// Served rows that each publication changes; at most `destinations`.
    pub changed: u8,
}

/// What the reads found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// The probe.
    pub config: Config,
    /// Reads made.
    pub completed: u64,
    /// Reads not made because their instant had passed.
    pub skipped: u64,
    /// Reads made that began later than [`LATE`] after their instant.
    pub late: u64,
    /// Nanoseconds from the instant of a read to its begin.
    pub lateness: Option<Quantiles>,
    /// What the attempts gave.
    pub tally: Tally,
    /// Nanoseconds until a snapshot, of the reads that got one.
    pub snapshot: Option<Quantiles>,
    /// Nanoseconds until the rows, of the same reads.
    pub rows: Option<Quantiles>,
    /// The time of all slots of the reads, in nanoseconds: the window.
    pub window_ns: u64,
    /// Slots of the writer in the window; 0 if it publishes without a pause.
    pub scheduled_writes: u64,
    /// Publications that were complete in the window.
    pub published: u64,
    /// Slots of the writer without one.
    pub skipped_writes: u64,
    /// Of the publications, those that began later than [`LATE`] after their instant.
    pub late_writes: u64,
}

impl Outcome {
    /// The reads that got a value, which are those that the times are of.
    #[must_use]
    pub fn with_value(&self) -> u64 {
        self.completed.saturating_sub(self.tally.gave_up)
    }

    /// The publications in a second that the writer really made.
    #[must_use]
    pub fn writes_per_second(&self) -> u64 {
        u128::from(self.published)
            .saturating_mul(1_000_000_000)
            .checked_div(u128::from(self.window_ns))
            .map_or(0, |rate| u64::try_from(rate).unwrap_or(u64::MAX))
    }

    /// The record, one JSON line. The times of reads that there were none of are
    /// left out.
    #[must_use]
    pub fn line(&self, labels: &Labels) -> String {
        let (config, tally) = (&self.config, &self.tally);
        let mut fields = vec!["\"probe\":\"cell\"".to_string()];
        for (name, value) in [
            ("read_period_ns", config.read_period_ns),
            ("seed", config.seed),
            ("period_ns", config.period_ns),
            ("destinations", config.destinations.into()),
            ("changed", config.changed.into()),
            ("attempts", ACK_READ_ATTEMPTS.into()),
            ("scheduled", config.reads),
            ("completed", self.completed),
            ("skipped", self.skipped),
            ("late", self.late),
            ("first_in_progress", tally.first_in_progress),
            ("first_changed", tally.first_changed),
            ("first_untold", tally.first_untold),
            ("after_retries", tally.after_retries),
            ("without_value", tally.without_value),
            ("gave_up", tally.gave_up),
            ("with_value", self.with_value()),
            ("window_ns", self.window_ns),
            ("scheduled_writes", self.scheduled_writes),
            ("published", self.published),
            ("writes_per_second", self.writes_per_second()),
            ("skipped_writes", self.skipped_writes),
            ("late_writes", self.late_writes),
        ] {
            fields.push(format!("\"{name}\":{value}"));
        }
        for (name, times) in [
            ("lateness", self.lateness),
            ("snapshot", self.snapshot),
            ("rows", self.rows),
        ] {
            fields.extend(times.iter().flat_map(|all| all.fields(name, "ns")));
        }
        for (name, value) in [
            ("host", labels.host.as_str()),
            ("cpu", &labels.cpu),
            ("profile", labels.profile),
            ("commit", COMMIT),
            ("build", BUILD),
            ("environment", &labels.qualification),
        ] {
            fields.push(format!("\"{name}\":\"{value}\""));
        }
        format!("{{{},\"decides_a_target\":false}}", fields.join(","))
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (config, tally) = (&self.config, &self.tally);
        writeln!(
            f,
            "fanout-cell reads={} read_period_ns={} seed={} period_ns={} destinations={} changed={}; build {BUILD}, commit {COMMIT}",
            config.reads,
            config.read_period_ns,
            config.seed,
            config.period_ns,
            config.destinations,
            config.changed
        )?;
        writeln!(
            f,
            "  {} publications of {} scheduled, {} in a second; {} skipped, {} late",
            self.published,
            self.scheduled_writes,
            self.writes_per_second(),
            self.skipped_writes,
            self.late_writes
        )?;
        writeln!(
            f,
            "  {} reads made, {} skipped, {} late",
            self.completed, self.skipped, self.late
        )?;
        writeln!(
            f,
            "  first attempts: {} found a publication in progress, {} were overtaken by one, {} failed untold",
            tally.first_in_progress, tally.first_changed, tally.first_untold
        )?;
        writeln!(
            f,
            "  {} reads got a value after a retry, {} got none in {ACK_READ_ATTEMPTS} attempts, {} of them gave up",
            tally.after_retries, tally.without_value, tally.gave_up
        )?;
        for (what, times) in [
            ("late by", self.lateness),
            ("until a snapshot, if one came", self.snapshot),
            ("until the rows, if a snapshot came", self.rows),
        ] {
            if let Some(times) = times {
                writeln!(
                    f,
                    "  {what} (ns): p50 {} p99 {} p99.9 {} max {}",
                    times.p50, times.p99, times.p999, times.max
                )?;
            }
        }
        write!(f, "  {LIMITS}")
    }
}

fn served(slot: u8) -> MembershipId {
    MembershipId {
        slot: slot.into(),
        generation: 1,
    }
}

fn address(slot: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], slot.into()))
}

/// The rows of `destinations` that are served, and of as many that ended.
fn members(destinations: u8) -> Result<Memberships, MembershipError> {
    let mut members = Memberships::new(destinations);
    for slot in 0..destinations {
        let address = address(slot);
        let ended = MembershipId {
            generation: 0,
            ..served(slot)
        };
        members.join(address, ended)?;
        members.end(address, ended)?;
        members.join(address, served(slot))?;
    }
    Ok(members)
}

/// The run of every lane of a changed row at `epoch`.
fn run_at(epoch: u64) -> Option<ProvenRun> {
    ProvenRun::new(epoch, epoch.saturating_add(1))
}

/// Whether `rows` are those that the publication of `epoch` left.
fn whole(rows: &[MembershipRow], config: &Config, epoch: u64) -> bool {
    let right = rows.iter().all(|row| {
        let changes = row.served && row.membership.slot < u32::from(config.changed);
        let run = if changes { run_at(epoch) } else { None };
        row.runs.iter().all(|found| *found == run)
    });
    right && rows.len() == usize::from(config.destinations).saturating_mul(2)
}

/// Slots of one length with one instant in each, all in nanoseconds from a begin.
#[derive(Debug, Clone, Copy)]
struct Slots {
    /// At least 1.
    period: u64,
    /// `None` for the middle of each slot.
    seed: Option<u64>,
}

impl Slots {
    /// The instant of `slot`, which depends on nothing else.
    fn instant(&self, slot: u64) -> u64 {
        // The word that the generator with this seed gives at this place.
        const STEP: u64 = 0x9e37_79b9_7f4a_7c15;
        let phase = self.seed.map_or(self.period / 2, |seed| {
            let state = seed.wrapping_add(slot.wrapping_mul(STEP));
            SplitMix64::new(state).next_u64() % self.period
        });
        slot.saturating_mul(self.period).saturating_add(phase)
    }

    /// The first slot from `from` on whose instant has not passed at `now`.
    fn next(&self, from: u64, now: u64) -> u64 {
        let slot = from.max(now / self.period);
        if self.instant(slot) < now {
            slot.saturating_add(1)
        } else {
            slot
        }
    }
}

/// What the threads tell each other.
#[derive(Debug, Default)]
struct Signals {
    /// The first publication is made.
    ready: AtomicBool,
    /// The begin of the window.
    begin: OnceLock<Instant>,
    /// The window is over and the reads are done.
    stop: AtomicBool,
}

/// What the writer did in the window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Writes {
    published: u64,
    late: u64,
}

/// Changes the rows and publishes them as `epoch` once `wait` says so; `false` if it
/// says no.
fn publish_one(
    members: &mut Memberships,
    config: &Config,
    epoch: u64,
    wait: impl FnOnce() -> bool,
) -> Result<bool, MembershipError> {
    for slot in 0..config.changed {
        for lane in (0..Lane::COUNT).filter_map(|lane| Lane::try_new(lane).ok()) {
            members.prove(address(slot), served(slot), lane, run_at(epoch))?;
        }
    }
    if !wait() {
        return Ok(false);
    }
    members.publish(Applied {
        epoch,
        positions: [epoch; 4],
        in_flight: epoch,
    });
    Ok(true)
}

/// The slots of the writer; `None` if it publishes without a pause.
fn write_slots(config: &Config) -> Option<Slots> {
    (config.period_ns > 0).then_some(Slots {
        period: config.period_ns,
        seed: None,
    })
}

/// Publishes from epoch 2 on until `stop`, and counts what was complete within
/// `window`. `clock` gives the nanoseconds since the begin of the window.
fn publish(
    members: &mut Memberships,
    config: &Config,
    window: u64,
    clock: impl Fn() -> u64,
    stop: impl Fn() -> bool,
) -> Result<Writes, MembershipError> {
    let slots = write_slots(config);
    let mut writes = Writes::default();
    let (mut epoch, mut from) = (1_u64, 0_u64);
    loop {
        epoch = epoch.wrapping_add(1);
        let mut lateness = 0;
        let made = publish_one(members, config, epoch, || {
            if let Some(slots) = &slots {
                let slot = slots.next(from, clock());
                from = slot.saturating_add(1);
                let instant = slots.instant(slot);
                let mut now = clock();
                while now < instant && !stop() {
                    spin_loop();
                    now = clock();
                }
                lateness = now.saturating_sub(instant);
            }
            !stop()
        })?;
        if !made {
            return Ok(writes);
        }
        if clock() < window {
            bump(&mut writes.published);
            if lateness > nanos(LATE) {
                bump(&mut writes.late);
            }
        }
    }
}

/// What the attempts of the reads gave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Reads whose first attempt began inside a publication.
    pub first_in_progress: u64,
    /// Reads whose first attempt was overtaken by a publication.
    pub first_changed: u64,
    /// Reads whose first attempt failed for one of these reasons, in a cell without
    /// rows.
    pub first_untold: u64,
    /// Reads that got a value within [`ACK_READ_ATTEMPTS`] attempts, but not at the
    /// first one.
    pub after_retries: u64,
    /// Reads that got none in those attempts: the driver says pending.
    /// Those that got one later are here too.
    pub without_value: u64,
    /// Of those, the ones that got none until [`GIVE_UP`] either.
    pub gave_up: u64,
}

impl Tally {
    /// Reads with `attempt` until it gives a value or, after the attempts of the
    /// driver, until `expired`.
    fn read<T>(
        &mut self,
        mut attempt: impl FnMut() -> Result<T, Option<Unread>>,
        mut expired: impl FnMut() -> bool,
    ) -> Option<T> {
        let mut made = 0_u32;
        loop {
            made = made.saturating_add(1);
            let failed = match attempt() {
                Ok(value) => {
                    if (2..=ACK_READ_ATTEMPTS).contains(&made) {
                        bump(&mut self.after_retries);
                    }
                    return Some(value);
                }
                Err(failed) => failed,
            };
            if made == 1 {
                bump(match failed {
                    Some(Unread::InProgress) => &mut self.first_in_progress,
                    Some(Unread::Changed) => &mut self.first_changed,
                    None => &mut self.first_untold,
                });
            }
            if made == ACK_READ_ATTEMPTS {
                bump(&mut self.without_value);
            }
            if made >= ACK_READ_ATTEMPTS && expired() {
                bump(&mut self.gave_up);
                return None;
            }
        }
    }
}

fn bump(count: &mut u64) {
    *count = count.saturating_add(1);
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// The times of the reads so far, in nanoseconds.
#[derive(Debug, Default)]
struct Times {
    lateness: Vec<u64>,
    snapshot: Vec<u64>,
    rows: Vec<u64>,
}

impl Times {
    /// With room for `reads` of them, so that no read waits for more.
    fn with_room_for(reads: u64) -> Result<Self, BenchError> {
        let reads = usize::try_from(reads).unwrap_or(usize::MAX);
        let mut times = Self::default();
        for all in [&mut times.lateness, &mut times.snapshot, &mut times.rows] {
            all.try_reserve_exact(reads)
                .map_err(|cause| error("room for the times", cause))?;
        }
        Ok(times)
    }
}

/// One read as the driver makes it, and on until [`GIVE_UP`]. It was due at `due`. Its
/// value, if any, and the rows go through `check`. Everything is noted down after the
/// last time is taken.
fn read(
    cell: &AppliedEpoch,
    due: Instant,
    tally: &mut Tally,
    times: &mut Times,
    check: impl FnOnce(Applied, &[MembershipRow]) -> bool,
) -> bool {
    let begin = Instant::now();
    let plain = cell.room() == 0;
    let mut copied = CopiedRows::with_room_for(cell);
    let first = Instant::now();
    let found = tally.read(
        || {
            if plain {
                black_box(cell).try_read().ok_or(None)
            } else {
                let read = black_box(cell).try_read_rows(&mut copied);
                read.map(|(applied, _)| applied).map_err(Some)
            }
        },
        || first.elapsed() >= GIVE_UP,
    );
    let snapshot = first.elapsed();
    let lateness = nanos(begin.saturating_duration_since(due));
    let Some(applied) = found else {
        times.lateness.push(lateness);
        return true;
    };
    let rows: Vec<MembershipRow> = black_box(copied.rows().collect());
    let all = begin.elapsed();
    times.lateness.push(lateness);
    times.snapshot.push(nanos(snapshot));
    times.rows.push(nanos(all));
    check(applied, &rows)
}

/// Runs `config`.
///
/// # Errors
///
/// No read or no period for it, more changed rows than destinations, a thread that
/// did not start, or a value that no publication wrote.
pub fn run(config: Config) -> Result<Outcome, BenchError> {
    if config.reads == 0 || config.read_period_ns == 0 {
        return Err(BenchError(
            "fanout-cell: the reads and their period are at least 1".into(),
        ));
    }
    if config.changed > config.destinations {
        return Err(BenchError(
            "fanout-cell: no more rows can change than there are destinations".into(),
        ));
    }
    let mut times = Times::with_room_for(config.reads)?;
    let mut members = members(config.destinations).map_err(|cause| error("the rows", cause))?;
    let cell = Arc::clone(members.cell());
    let window = config.reads.saturating_mul(config.read_period_ns);
    let signals = Arc::new(Signals::default());
    let thread = {
        let signals = Arc::clone(&signals);
        let stop = move |signals: &Signals| signals.stop.load(Ordering::Relaxed);
        thread::Builder::new()
            .name("fanout-cell".into())
            .spawn(move || {
                publish_one(&mut members, &config, 1, || true)?;
                signals.ready.store(true, Ordering::Release);
                let begin = signals.begin.wait();
                let clock = || nanos(begin.elapsed());
                publish(&mut members, &config, window, clock, || stop(&signals))
            })
            .map_err(|cause| error("writer thread", cause))?
    };
    while !signals.ready.load(Ordering::Acquire) && !thread.is_finished() {
        thread::yield_now();
    }
    let begin = *signals.begin.get_or_init(Instant::now);
    let clock = || nanos(begin.elapsed());
    let wait_until = |instant: u64| {
        while clock() < instant {
            spin_loop();
        }
    };
    let slots = Slots {
        period: config.read_period_ns,
        seed: Some(config.seed),
    };
    let (mut tally, mut whole_reads, mut from) = (Tally::default(), true, 0_u64);
    while from < config.reads {
        let slot = slots.next(from, clock());
        if slot >= config.reads {
            break;
        }
        from = slot.saturating_add(1);
        let instant = slots.instant(slot);
        // An instant that the clock cannot name is never reached either.
        let due = begin
            .checked_add(Duration::from_nanos(instant))
            .unwrap_or(begin);
        wait_until(instant);
        whole_reads &= read(&cell, due, &mut tally, &mut times, |applied, rows| {
            let epoch = applied.epoch;
            whole(rows, &config, epoch)
                && applied.positions == [epoch; 4]
                && applied.in_flight == epoch
        });
    }
    // The last read can be done before the last slots of the writer.
    wait_until(window);
    signals.stop.store(true, Ordering::Relaxed);
    let writes = thread
        .join()
        .map_err(|_| BenchError("the writer thread panicked".into()))?
        .map_err(|cause| error("the rows", cause))?;
    if !whole_reads {
        return Err(BenchError("a read mixed two publications".into()));
    }
    let completed = u64::try_from(times.lateness.len()).unwrap_or(u64::MAX);
    let late = times.lateness.iter().filter(|by| **by > nanos(LATE));
    let late = u64::try_from(late.count()).unwrap_or(u64::MAX);
    let scheduled_writes = write_slots(&config).map_or(0, |slots| slots.next(0, window));
    Ok(Outcome {
        config,
        completed,
        skipped: config.reads.saturating_sub(completed),
        late,
        lateness: Quantiles::of(times.lateness),
        tally,
        snapshot: Quantiles::of(times.snapshot),
        rows: Quantiles::of(times.rows),
        window_ns: window,
        scheduled_writes,
        published: writes.published,
        skipped_writes: scheduled_writes.saturating_sub(writes.published),
        late_writes: writes.late,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "tests, as ADR-0007 allows"
    )]

    use super::*;

    /// What a read counts if its first value comes at attempt `at` and time runs out
    /// at attempt `end`, and how many it made.
    fn attempts(at: u32, end: u32, why: Option<Unread>) -> (u32, bool, Tally) {
        let made = std::cell::Cell::new(0);
        let mut tally = Tally::default();
        let found = tally.read(
            || {
                made.set(made.get() + 1);
                if made.get() == at { Ok(()) } else { Err(why) }
            },
            || made.get() >= end,
        );
        (made.get(), found.is_some(), tally)
    }

    /// A value at the last attempt of the driver is a value; one after it is the
    /// pending of the driver, with or without a value in the end.
    #[test]
    fn a_read_is_counted_by_what_it_got() {
        assert_eq!(ACK_READ_ATTEMPTS, 8);
        for (at, end, made, counts) in [
            (1, 0, 1, [0, 0, 0, 0]),
            (2, 0, 2, [1, 1, 0, 0]),
            (8, 0, 8, [1, 1, 0, 0]),
            (9, 9, 9, [1, 0, 1, 0]),
            (9, 0, 8, [1, 0, 1, 1]),
            (99, 20, 20, [1, 0, 1, 1]),
        ] {
            for why in [Some(Unread::InProgress), Some(Unread::Changed), None] {
                let (asked, found, tally) = attempts(at, end, why);
                let [first, after_retries, without_value, gave_up] = counts;
                let of = |reason| if why == reason { first } else { 0 };
                let expected = Tally {
                    first_in_progress: of(Some(Unread::InProgress)),
                    first_changed: of(Some(Unread::Changed)),
                    first_untold: of(None),
                    after_retries,
                    without_value,
                    gave_up,
                };
                assert_eq!((asked, found), (made, gave_up == 0), "{at}");
                assert_eq!(tally, expected, "{at}");
            }
        }
    }

    /// The instant of a slot is in it and is that of its number and the seed, not of
    /// what was asked before; the seeds give different ones.
    #[test]
    fn the_instants_are_those_of_the_seed_and_the_slot() {
        let of = |seed| Slots {
            period: 1_000,
            seed: Some(seed),
        };
        let mut words = SplitMix64::new(7);
        let mut different = 0;
        for slot in 0..1_000 {
            let instant = of(7).instant(slot);
            assert_eq!(instant, slot * 1_000 + words.next_u64() % 1_000);
            different += u32::from(instant != of(8).instant(slot));
        }
        assert!(different > 900, "{different}");
        let middles = Slots {
            period: 100,
            seed: None,
        };
        assert_eq!([0, 1, 7].map(|slot| middles.instant(slot)), [50, 150, 750]);
    }

    /// The next slot is the first one whose instant has not passed, whatever the
    /// distance, and never one that was used.
    #[test]
    fn a_slot_that_has_passed_is_skipped() {
        for seed in [None, Some(1), Some(2)] {
            for period in [1, 3, 100] {
                let slots = Slots { period, seed };
                for from in [0, 1, 5] {
                    for now in 0..2_000 {
                        let first = (from..).find(|slot| slots.instant(*slot) >= now);
                        assert_eq!(Some(slots.next(from, now)), first);
                    }
                }
            }
        }
        // An hour late with slots of a nanosecond is one division.
        let slots = Slots {
            period: 1,
            seed: Some(1),
        };
        assert_eq!(slots.next(3, 3_600_000_000_000), 3_600_000_000_000);
    }

    /// A read that gives up has no time until a value, and one that gets a value has
    /// both.
    #[test]
    fn a_read_that_gave_up_has_no_time() {
        for destinations in [0, 2] {
            let mut members = members(destinations).unwrap();
            let (mut tally, mut times) = (Tally::default(), Times::default());
            let applied = Applied {
                epoch: 3,
                positions: [3; 4],
                in_flight: 3,
            };
            members.publish(applied);
            // Both are noted as late, the one without a value too.
            let due = Instant::now();
            thread::sleep(LATE * 2);
            let rows = usize::from(destinations) * 2;
            assert!(read(
                members.cell(),
                due,
                &mut tally,
                &mut times,
                |found, got| { found == applied && got.len() == rows }
            ));
            assert_eq!((times.snapshot.len(), times.rows.len()), (1, 1));
            assert!(times.snapshot[0] <= times.rows[0]);
            assert_eq!(tally, Tally::default());

            members.cell().stall_writer();
            let never = |_: Applied, _: &[MembershipRow]| panic!("there is no value");
            assert!(read(members.cell(), due, &mut tally, &mut times, never));
            assert_eq!((times.snapshot.len(), times.rows.len()), (1, 1));
            assert_eq!((tally.without_value, tally.gave_up), (1, 1));
            assert_eq!(times.lateness.len(), 2);
            assert!(times.lateness.iter().all(|by| *by >= nanos(LATE * 2)));
            let told = u64::from(destinations > 0);
            assert_eq!(
                (tally.first_in_progress, tally.first_untold),
                (told, 1 - told)
            );
        }
    }

    /// The writer over a window of ten slots of 1 ms, with a clock that goes on by
    /// 100 ns each time it is asked and jumps from `leaves` to `returns` once: then
    /// the thread did not run. It is stopped at the first look after the window.
    fn writes(leaves: u64, returns: u64) -> (Writes, u64) {
        const WINDOW: u64 = 10_000_000;
        let config = Config {
            reads: 10,
            read_period_ns: 1_000_000,
            seed: 1,
            period_ns: 1_000_000,
            destinations: 1,
            changed: 1,
        };
        let time = std::cell::Cell::new(0);
        let clock = || {
            let now = time.get();
            let away = now < returns && now + 100 > leaves;
            time.set(if away { returns } else { now + 100 });
            now
        };
        let mut members = members(1).unwrap();
        let writes = publish(&mut members, &config, WINDOW, clock, || time.get() > WINDOW);
        (
            writes.unwrap(),
            write_slots(&config).unwrap().next(0, WINDOW),
        )
    }

    /// Every slot in the window is a publication in it or was skipped, wherever the
    /// writer was away.
    #[test]
    fn the_slots_of_the_writer_are_those_of_the_window() {
        let made = |published, late| (Writes { published, late }, 10);
        // Never away: the publication before the window costs no slot.
        assert_eq!(writes(u64::MAX, 0), made(10, 0));
        // It did not run in the window at all.
        assert_eq!(writes(0, 20_000_000), made(0, 0));
        // Away while it waited for slot 3, until slot 5: 3 is late, 4 and 5 are gone.
        assert_eq!(writes(2_700_000, 5_700_000), made(8, 1));
        // The same, and it came back after the end: 3 to 9 are gone.
        assert_eq!(writes(2_700_000, 10_700_000), made(3, 0));
    }
}
