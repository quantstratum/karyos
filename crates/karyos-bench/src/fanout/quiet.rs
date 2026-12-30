// SPDX-License-Identifier: Apache-2.0

//! Whether the host was quiet during the measured interval: the processor time
//! that others used meanwhile. Known on Linux only.
//!
//! The limit is on the time of other processes, in user and in system mode, and on
//! what a hypervisor took (steal). Interrupt time is reported apart and does not
//! count: the kernel moves the datagrams of the run itself there, and nothing tells
//! that from the work of others. It is one figure for the whole interval, so a
//! short burst weighs little in a long one.

use std::fmt;

/// The most that others may use for a run to count, in percent of one processor.
/// A compiler or a test takes a whole one, and an idle service close to none.
pub const LIMIT_PERCENT: f64 = 10.0;

/// The processor time of others, each part in percent of one processor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Busy {
    /// What the limit is on: user, system and steal.
    pub counted: f64,
    /// The part of it in system mode. The kernel splits the time of a process by
    /// samples, so this is less exact than the sum.
    pub system: f64,
    /// The part of it that a hypervisor took.
    pub steal: f64,
    /// Interrupts, those of the run too: not counted.
    pub interrupts: f64,
}

impl Busy {
    /// Whether it is within [`LIMIT_PERCENT`].
    #[must_use]
    pub fn quiet(self) -> bool {
        self.counted <= LIMIT_PERCENT
    }
}

impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "others used {:.1} percent of one processor (at most {LIMIT_PERCENT} for a run that counts), {:.1} of it in system mode and {:.1} stolen; interrupts, not counted: {:.1}",
            self.counted, self.system, self.steal, self.interrupts
        )
    }
}

/// The ticks of the host and of this process at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ticks {
    /// Of every process.
    user: u64,
    system: u64,
    interrupts: u64,
    steal: u64,
    /// All time of every processor.
    all: u64,
    /// Of this process.
    own_user: u64,
    own_system: u64,
    processors: u64,
}

/// `stat` is `/proc/stat` and `own` is `/proc/self/stat`.
fn parse(stat: &str, own: &str) -> Option<Ticks> {
    let total = stat.lines().find(|line| line.starts_with("cpu "))?;
    let fields: Vec<u64> = total
        .split_whitespace()
        .skip(1)
        // Guest time, after these, is in the user time already.
        .take(8)
        .map(|field| field.parse().ok())
        .collect::<Option<_>>()?;
    let [user, nice, system, _, _, irq, softirq, steal] = fields.as_slice() else {
        return None;
    };
    let processors = stat
        .lines()
        .filter(|line| {
            line.strip_prefix("cpu")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    // The name, in parentheses, can hold spaces: `utime` is the 12th field after
    // it, and `stime` the next one.
    let mut own = own.rsplit_once(')')?.1.split_whitespace().skip(11);
    Some(Ticks {
        user: user.checked_add(*nice)?,
        system: *system,
        interrupts: irq.checked_add(*softirq)?,
        steal: *steal,
        all: fields
            .iter()
            .try_fold(0u64, |sum, one| sum.checked_add(*one))?,
        own_user: own.next()?.parse().ok()?,
        own_system: own.next()?.parse().ok()?,
        processors: u64::try_from(processors).ok()?,
    })
}

fn between(from: Ticks, to: Ticks) -> Option<Busy> {
    let own_system = to.own_system.checked_sub(from.own_system)?;
    let own = to
        .own_user
        .checked_sub(from.own_user)?
        .checked_add(own_system)?;
    let system = to.system.checked_sub(from.system)?;
    // Steal can go back a little on some hypervisors.
    let steal = to.steal.saturating_sub(from.steal);
    let others = to
        .user
        .checked_sub(from.user)?
        .checked_add(system)?
        .saturating_sub(own)
        .checked_add(steal)?;
    let one = to
        .all
        .checked_sub(from.all)?
        .checked_div(from.processors)
        .filter(|ticks| *ticks > 0)?;
    #[allow(clippy::cast_precision_loss, reason = "a percentage for a reader")]
    let percent = |ticks: u64| ticks as f64 * 100.0 / one as f64;
    Some(Busy {
        counted: percent(others),
        system: percent(system.saturating_sub(own_system)),
        steal: percent(steal),
        interrupts: percent(to.interrupts.saturating_sub(from.interrupts)),
    })
}

/// An interval being watched.
#[derive(Debug)]
pub struct Watch(Ticks);

impl Watch {
    /// From now on; `None` where the host does not say.
    #[must_use]
    pub fn start() -> Option<Self> {
        // The host first here and last in `stop`: what this process uses between
        // the two reads counts as the work of others, never the reverse.
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let own = std::fs::read_to_string("/proc/self/stat").ok()?;
        parse(&stat, &own).map(Self)
    }

    /// What others used since; `None` for less than a tick.
    #[must_use]
    pub fn stop(self) -> Option<Busy> {
        let own = std::fs::read_to_string("/proc/self/stat").ok()?;
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        between(self.0, parse(&stat, &own)?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    /// `host` is user, system, idle, soft interrupts and steal.
    fn at(host: [u64; 5], own: [u64; 2]) -> Ticks {
        let [user, system, idle, soft, steal] = host;
        let stat = format!(
            "cpu  {user} 0 {system} {idle} 0 0 {soft} {steal} 99 0\ncpu0 1 2\ncpu1 1 2\nintr 5\n"
        );
        let [utime, stime] = own;
        let own = format!("42 (a (b) c) S 1 1 1 0 -1 4194304 1 0 0 0 {utime} {stime} 0 0 20 0 1");
        parse(&stat, &own).unwrap()
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn others_are_what_this_process_did_not_use() {
        let from = at([100, 40, 1000, 7, 0], [50, 30]);
        assert_eq!((from.user, from.system, from.processors), (100, 40, 2));
        // 200 ticks over two processors: 100 for one. This process used 90 of the
        // 95 in user mode and 20 of the 24 in system mode.
        let busy = between(from, at([195, 64, 1070, 18, 0], [140, 50])).unwrap();
        assert!(near(busy.counted, 9.0) && near(busy.system, 4.0), "{busy}");
        assert!(near(busy.interrupts, 11.0), "{busy}");
        assert!(busy.quiet());
        assert_eq!(between(from, from), None);
    }

    /// Work of others in the kernel, or time that a hypervisor took, is no quiet
    /// host either.
    #[test]
    fn system_time_and_steal_count() {
        let from = at([0; 5], [0; 2]);
        let kernel = between(from, at([0, 11, 189, 0, 0], [0; 2])).unwrap();
        let stolen = between(from, at([0, 0, 189, 0, 11], [0; 2])).unwrap();
        assert!(!kernel.quiet() && near(kernel.system, 11.0), "{kernel}");
        assert!(!stolen.quiet() && near(stolen.steal, 11.0), "{stolen}");
        let interrupts = between(from, at([0, 0, 100, 100, 0], [0; 2])).unwrap();
        assert!(interrupts.quiet(), "{interrupts}");
    }

    #[test]
    fn what_is_no_such_file_is_not_known() {
        assert_eq!(parse("", ""), None);
        assert_eq!(parse("cpu  1 2\n", "1 (a) S"), None);
    }
}
