// SPDX-License-Identifier: Apache-2.0

//! How often the acknowledgement of a close finds the cell of a sender in the
//! middle of a publication (`karyos-bench fanout-cell`): one thread publishes an
//! [`AppliedEpoch`] at a fixed pace while another reads it as the driver does,
//! with [`ACK_READ_ATTEMPTS`] attempts. A read that uses them all reports its
//! sender as pending.

use std::fmt;
use std::hint::{black_box, spin_loop};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use karyos_driver::guard_ack::ACK_READ_ATTEMPTS;
use karyos_sys::applied_epoch::{Applied, AppliedEpoch};

use crate::env::Labels;
use crate::workloads::{BenchError, error};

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
    /// Reads that needed more than one attempt and got a value.
    pub again: u64,
    /// Reads that used up their attempts.
    pub exhausted: u64,
}

impl Outcome {
    /// The record, one JSON line.
    #[must_use]
    pub fn line(&self, labels: &Labels) -> String {
        format!(
            "{{\"probe\":\"cell\",\"reads\":{},\"period_ns\":{},\"attempts\":{ACK_READ_ATTEMPTS},\"published\":{},\"again\":{},\"exhausted\":{},\"host\":\"{}\",\"cpu\":\"{}\",\"profile\":\"{}\",\"commit\":\"{}\",\"environment\":\"{}\",\"decides_a_target\":false}}",
            self.config.reads,
            self.config.period_ns,
            self.published,
            self.again,
            self.exhausted,
            labels.host,
            labels.cpu,
            labels.profile,
            labels.commit,
            labels.qualification
        )
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fanout-cell reads={} period_ns={}: {} publications, {} reads needed another attempt, {} used all {ACK_READ_ATTEMPTS}",
            self.config.reads, self.config.period_ns, self.published, self.again, self.exhausted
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
    let (mut again, mut exhausted, mut torn) = (0u64, 0u64, false);
    for _ in 0..config.reads {
        let found = (0..ACK_READ_ATTEMPTS)
            .find_map(|attempt| black_box(&*cell).try_read().map(|value| (attempt, value)));
        match found {
            Some((attempt, value)) => {
                again = again.saturating_add(u64::from(attempt > 0));
                torn |= value.positions != [value.epoch; 4] || value.in_flight != value.epoch;
            }
            None => exhausted = exhausted.saturating_add(1),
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
        again,
        exhausted,
    })
}
