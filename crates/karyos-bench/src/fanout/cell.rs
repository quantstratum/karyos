// SPDX-License-Identifier: Apache-2.0

//! How often the acknowledgement of a close finds the cell of a sender in the
//! middle of a publication (`karyos-bench fanout-cell`): one thread publishes an
//! [`AppliedEpoch`] at a fixed pace while another reads it as the driver does,
//! with [`ACK_READ_ATTEMPTS`] attempts. A read that gets no value at any of them
//! reports its sender as pending.

use std::fmt;
use std::hint::{black_box, spin_loop};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use karyos_driver::guard_ack::ACK_READ_ATTEMPTS;
use karyos_sys::applied_epoch::{Applied, AppliedEpoch};

use super::COMMIT;
use crate::env::Labels;
use crate::wire::stage::BUILD;
use crate::workloads::{BenchError, error};

/// What no probe establishes, printed with each one.
pub const LIMITS: &str = "no performance target is decided: two threads share one host and its \
cores, one of them publishes without a pause but for the period, and no sender does its work";

/// One probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Reads, each of up to [`ACK_READ_ATTEMPTS`] attempts.
    pub reads: u64,
    /// Nanoseconds from one publication to the next; 0 for one after the other.
    pub period_ns: u64,
}

/// What the reads found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// The probe.
    pub config: Config,
    /// Publications meanwhile.
    pub published: u64,
    /// Reads that got a value, but not at the first attempt.
    pub after_retries: u64,
    /// Reads that got none at any attempt.
    pub without_value: u64,
}

impl Outcome {
    /// The record, one JSON line.
    #[must_use]
    pub fn line(&self, labels: &Labels) -> String {
        format!(
            "{{\"probe\":\"cell\",\"reads\":{},\"period_ns\":{},\"attempts\":{ACK_READ_ATTEMPTS},\"published\":{},\"after_retries\":{},\"without_value\":{},\"host\":\"{}\",\"cpu\":\"{}\",\"profile\":\"{}\",\"commit\":\"{COMMIT}\",\"build\":\"{BUILD}\",\"environment\":\"{}\",\"decides_a_target\":false}}",
            self.config.reads,
            self.config.period_ns,
            self.published,
            self.after_retries,
            self.without_value,
            labels.host,
            labels.cpu,
            labels.profile,
            labels.qualification
        )
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fanout-cell reads={} period_ns={}: {} publications, {} reads got a value after a retry, {} got none in {ACK_READ_ATTEMPTS} attempts; build {BUILD}, commit {COMMIT}\n  {LIMITS}",
            self.config.reads,
            self.config.period_ns,
            self.published,
            self.after_retries,
            self.without_value
        )
    }
}

fn publish(cell: &AppliedEpoch, period: Duration, stop: &AtomicBool, published: &AtomicU64) {
    let mut next = Instant::now();
    let mut epoch = 0u64;
    while !stop.load(Ordering::Relaxed) {
        epoch = epoch.wrapping_add(1);
        cell.publish(Applied {
            epoch,
            positions: [epoch; 4],
            in_flight: epoch,
        });
        published.store(epoch, Ordering::Release);
        if !period.is_zero() {
            next = next.checked_add(period).unwrap_or(next);
            while Instant::now() < next && !stop.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
    }
}

/// The first value that `read` gives in [`ACK_READ_ATTEMPTS`] attempts, and how many
/// it needed.
fn bounded<T>(mut read: impl FnMut() -> Option<T>) -> Option<(u32, T)> {
    (1..=ACK_READ_ATTEMPTS).find_map(|attempt| read().map(|value| (attempt, value)))
}

/// What the reads found so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Tally {
    after_retries: u64,
    without_value: u64,
}

impl Tally {
    /// Adds a read that needed `attempts`, or got nothing.
    fn add(&mut self, attempts: Option<u32>) {
        let count = match attempts {
            Some(1) => return,
            Some(_) => &mut self.after_retries,
            None => &mut self.without_value,
        };
        *count = count.saturating_add(1);
    }
}

/// Runs `config`.
///
/// # Errors
///
/// No read asked for, a thread that did not start, or a value that no
/// publication wrote.
pub fn run(config: Config) -> Result<Outcome, BenchError> {
    if config.reads == 0 {
        return Err(BenchError("fanout-cell: the reads are at least 1".into()));
    }
    let cell = Arc::new(AppliedEpoch::new());
    let stop = Arc::new(AtomicBool::new(false));
    let published = Arc::new(AtomicU64::new(0));
    let writer = {
        let (cell, stop) = (Arc::clone(&cell), Arc::clone(&stop));
        let published = Arc::clone(&published);
        thread::Builder::new()
            .name("fanout-cell".into())
            .spawn(move || {
                let period = Duration::from_nanos(config.period_ns);
                publish(&cell, period, &stop, &published);
            })
            .map_err(|cause| error("writer thread", cause))?
    };
    while published.load(Ordering::Acquire) == 0 && !writer.is_finished() {
        thread::yield_now();
    }
    let first = published.load(Ordering::Acquire);
    let (mut tally, mut torn) = (Tally::default(), false);
    for _ in 0..config.reads {
        let found = bounded(|| black_box(&*cell).try_read());
        tally.add(found.map(|(attempts, _)| attempts));
        if let Some((_, value)) = found {
            torn |= value.positions != [value.epoch; 4] || value.in_flight != value.epoch;
        }
    }
    let last = published.load(Ordering::Acquire);
    stop.store(true, Ordering::Relaxed);
    writer
        .join()
        .map_err(|_| BenchError("the writer thread panicked".into()))?;
    if torn {
        return Err(BenchError("a read mixed two publications".into()));
    }
    Ok(Outcome {
        config,
        published: last.saturating_sub(first),
        after_retries: tally.after_retries,
        without_value: tally.without_value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read that finds a value at attempt `at`, or never.
    fn read(at: Option<u32>) -> (u32, Option<u32>) {
        let mut asked = 0;
        let found = bounded(|| {
            asked += 1;
            (Some(asked) == at).then_some(())
        });
        (asked, found.map(|(attempts, ())| attempts))
    }

    /// A value at the last attempt is a value, and a read without one is no retry
    /// that helped.
    #[test]
    fn a_read_is_counted_by_what_it_got() {
        assert_eq!(ACK_READ_ATTEMPTS, 8);
        for (at, after_retries, without_value) in [
            (Some(1), 0, 0),
            (Some(2), 1, 0),
            (Some(8), 1, 0),
            (None, 0, 1),
        ] {
            let (asked, got) = read(at);
            assert_eq!((asked, got), (at.unwrap_or(8), at));
            let mut tally = Tally::default();
            tally.add(got);
            let expected = Tally {
                after_retries,
                without_value,
            };
            assert_eq!(tally, expected, "{at:?}");
        }
    }
}
