// SPDX-License-Identifier: Apache-2.0

//! Whether the host was quiet during a run: the processor time that other
//! processes used meanwhile. Known on Linux only.
//!
//! Only time in user mode counts. The kernel moves the datagrams of the run itself
//! partly outside this process, so its time says nothing about others.

use std::fmt;

/// The most that others may use for a run to count, in percent of one processor.
/// A compiler or a test takes a whole one, and an idle service close to none.
pub const LIMIT_PERCENT: f64 = 10.0;

/// The processor time of others during a run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Busy(f64);

impl Busy {
    #[cfg(test)]
    pub(super) const fn of_percent(percent: f64) -> Self {
        Self(percent)
    }

    /// In percent of one processor.
    #[must_use]
    pub const fn percent(self) -> f64 {
        self.0
    }

    /// Whether it is within [`LIMIT_PERCENT`].
    #[must_use]
    pub fn quiet(self) -> bool {
        self.0 <= LIMIT_PERCENT
    }
}

impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "other processes used {:.1} percent of one processor (at most {LIMIT_PERCENT} for a run that counts)",
            self.0
        )
    }
}

/// The ticks of the host and of this process at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ticks {
    /// User time of every process.
    user: u64,
    /// All time of every processor.
    all: u64,
    /// User time of this process.
    own: u64,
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
    let processors = stat
        .lines()
        .filter(|line| {
            line.strip_prefix("cpu")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    // The name, in parentheses, can hold spaces: `utime` is the 12th field after
    // it.
    let own = own.rsplit_once(')')?.1.split_whitespace().nth(11)?;
    Some(Ticks {
        user: fields.first()?.checked_add(*fields.get(1)?)?,
        all: fields
            .iter()
            .try_fold(0u64, |sum, one| sum.checked_add(*one))?,
        own: own.parse().ok()?,
        processors: u64::try_from(processors).ok()?,
    })
}

fn between(from: Ticks, to: Ticks) -> Option<Busy> {
    let own = to.own.checked_sub(from.own)?;
    // The two files are read one after the other, so it can come out below 0.
    let others = to.user.checked_sub(from.user)?.saturating_sub(own);
    let one = to
        .all
        .checked_sub(from.all)?
        .checked_div(from.processors)
        .filter(|ticks| *ticks > 0)?;
    #[allow(clippy::cast_precision_loss, reason = "a percentage for a reader")]
    Some(Busy(others as f64 * 100.0 / one as f64))
}

/// A run being watched.
#[derive(Debug)]
pub struct Watch(Ticks);

impl Watch {
    fn read() -> Option<Ticks> {
        parse(
            &std::fs::read_to_string("/proc/stat").ok()?,
            &std::fs::read_to_string("/proc/self/stat").ok()?,
        )
    }

    /// From now on; `None` where the host does not say.
    #[must_use]
    pub fn start() -> Option<Self> {
        Self::read().map(Self)
    }

    /// What others used since; `None` for a run too short to tell.
    #[must_use]
    pub fn stop(self) -> Option<Busy> {
        between(self.0, Self::read()?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    fn at(user: u64, idle: u64, own: u64) -> Ticks {
        let stat = format!("cpu  {user} 0 10 {idle} 0 0 5 0 99 0\ncpu0 1 2\ncpu1 1 2\nintr 5\n");
        let own = format!("42 (a (b) c) S 1 1 1 0 -1 4194304 1 0 0 0 {own} 7 0 0 20 0 1 0 9 9 9");
        parse(&stat, &own).unwrap()
    }

    #[test]
    fn others_are_what_this_process_did_not_use() {
        let from = at(100, 1000, 50);
        assert_eq!((from.user, from.own, from.processors), (100, 50, 2));
        // 200 ticks over two processors: 100 for one. Others used 5 of them.
        let busy = between(from, at(195, 1105, 140)).unwrap();
        assert!((busy.percent() - 5.0).abs() < 1e-9, "{busy}");
        assert!(busy.quiet());
        assert!(!between(from, at(200, 1100, 100)).unwrap().quiet());
        assert_eq!(between(from, from), None);
    }

    #[test]
    fn what_is_no_such_file_is_not_known() {
        assert_eq!(parse("", ""), None);
        assert_eq!(parse("cpu  1 2\n", "1 (a) S"), None);
    }
}
