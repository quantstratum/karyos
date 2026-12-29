// SPDX-License-Identifier: Apache-2.0

//! The comparison of two builds by the time for each copy
//! (`karyos-bench fanout-compare`).
//!
//! The rule was set before the first run: the old build runs twice, as two sets of
//! runs, and if these differ by more than [`TOLERANCE_PERCENT`] the host is too
//! noisy and there is **no verdict**. The limit is not raised afterwards. Otherwise
//! the new build is compared with both sets of the old one together, by the median
//! over the runs of the median time for each copy.

use std::collections::BTreeMap;
use std::fmt;

use crate::report::field;

/// The largest difference that is no change, in percent.
pub const TOLERANCE_PERCENT: u64 = 3;

/// The fewest runs of a set, for each configuration.
pub const MIN_RUNS: usize = 3;

/// What has to be the same in the runs that are compared.
const KEY: [&str; 13] = [
    "kind",
    "destinations",
    "message",
    "messages",
    "warmup",
    "rate",
    "term",
    "receiver_threads",
    "host",
    "cpu",
    "os",
    "profile",
    "build",
];

/// The answer for one configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// None, and why.
    None(String),
    /// The new build is within the tolerance.
    Within,
    /// It takes longer.
    Slower,
    /// It takes less.
    Faster,
}

/// The comparison of one configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The configuration, as `name=value` pairs.
    pub key: String,
    /// The median time for each copy of the two sets of the old build together, in
    /// picoseconds.
    pub old: Option<u64>,
    /// That of the new one.
    pub new: Option<u64>,
    /// The answer.
    pub verdict: Verdict,
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.key)?;
        if let (Some(old), Some(new)) = (self.old, self.new) {
            writeln!(f, "  median time for each copy: old {old} ps, new {new} ps")?;
        }
        match &self.verdict {
            Verdict::None(why) => write!(f, "  no verdict: {why}"),
            Verdict::Within => write!(f, "  within {TOLERANCE_PERCENT} percent"),
            Verdict::Slower => write!(f, "  SLOWER by more than {TOLERANCE_PERCENT} percent"),
            Verdict::Faster => write!(f, "  faster by more than {TOLERANCE_PERCENT} percent"),
        }
    }
}

#[derive(Default)]
struct Set {
    values: Vec<u64>,
    /// Runs that do not count.
    left_out: usize,
    commits: Vec<String>,
}

/// The runs of a file of records, by configuration.
fn sets(text: &str) -> BTreeMap<String, Set> {
    let mut sets: BTreeMap<String, Set> = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let key: Option<Vec<String>> = KEY
            .iter()
            .map(|name| field(line, name).map(|value| format!("{name}={value}")))
            .collect();
        // A record of something else, such as a probe of the cell.
        let Some(key) = key else {
            continue;
        };
        let set = sets.entry(key.join(" ")).or_default();
        let value = field(line, "copy_p50_ps").and_then(|value| value.parse().ok());
        match (field(line, "counts"), value) {
            (Some("true"), Some(value)) => {
                set.values.push(value);
                let commit = field(line, "commit").unwrap_or("unknown").to_string();
                if !set.commits.contains(&commit) {
                    set.commits.push(commit);
                }
            }
            _ => set.left_out = set.left_out.saturating_add(1),
        }
    }
    sets
}

/// The lower median, so that it is a value that was measured.
fn median(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    let last = values.len().checked_sub(1)?;
    values.get(last / 2).copied()
}

/// Whether `b` is further from `a` than the tolerance, which is of `a`.
fn differs(a: u64, b: u64) -> bool {
    u128::from(a.abs_diff(b)) * 100 > u128::from(a) * u128::from(TOLERANCE_PERCENT)
}

fn judge(old: &Set, again: &Set, new: &Set) -> (Option<u64>, Option<u64>, Verdict) {
    let both = || old.values.iter().chain(&again.values).copied().collect();
    let medians = (median(both()), median(new.values.clone()));
    let verdict = 'verdict: {
        for (name, set) in [("old", old), ("old again", again), ("new", new)] {
            if set.values.len() < MIN_RUNS {
                break 'verdict Verdict::None(format!(
                    "{} runs of the set {name} count and {} do not; it needs {MIN_RUNS}",
                    set.values.len(),
                    set.left_out
                ));
            }
            if set.commits.len() != 1 {
                break 'verdict Verdict::None(format!("the set {name} mixes commits"));
            }
        }
        if old.commits != again.commits {
            break 'verdict Verdict::None("the two old sets are of different commits".into());
        }
        let (Some(first), Some(second)) =
            (median(old.values.clone()), median(again.values.clone()))
        else {
            break 'verdict Verdict::None("a set is empty".into());
        };
        if differs(first, second) || differs(second, first) {
            break 'verdict Verdict::None(format!(
                "the old build differs from itself by more than {TOLERANCE_PERCENT} percent: {first} and {second} ps"
            ));
        }
        match medians {
            (Some(a), Some(b)) if differs(a, b) && b > a => Verdict::Slower,
            (Some(a), Some(b)) if differs(a, b) => Verdict::Faster,
            _ => Verdict::Within,
        }
    };
    (medians.0, medians.1, verdict)
}

/// Compares the records of `new` with those of `old` and `again`, two sets of one
/// build: a row for each configuration that any of them has.
#[must_use]
pub fn compare(old: &str, again: &str, new: &str) -> Vec<Row> {
    let (old, again, new) = (sets(old), sets(again), sets(new));
    let mut keys: Vec<&String> = old.keys().chain(again.keys()).chain(new.keys()).collect();
    keys.sort_unstable();
    keys.dedup();
    let none = Set::default();
    keys.into_iter()
        .map(|key| {
            let (old, new, verdict) = judge(
                old.get(key).unwrap_or(&none),
                again.get(key).unwrap_or(&none),
                new.get(key).unwrap_or(&none),
            );
            Row {
                key: key.clone(),
                old,
                new,
                verdict,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(commit: &str, values: &[u64]) -> String {
        values
            .iter()
            .map(|value| line(commit, *value, true))
            .collect()
    }

    fn line(commit: &str, value: u64, counts: bool) -> String {
        let mut fields: Vec<String> = KEY.iter().map(|name| format!("\"{name}\":\"x\"")).collect();
        fields.push(format!("\"commit\":\"{commit}\""));
        fields.push(format!("\"counts\":{counts}"));
        fields.push(format!("\"copy_p50_ps\":{value}"));
        format!("{{{}}}\n", fields.join(","))
    }

    fn verdict(old: &str, again: &str, new: &str) -> Verdict {
        let mut rows = compare(old, again, new);
        assert_eq!(rows.len(), 1);
        rows.remove(0).verdict
    }

    #[test]
    fn three_percent_is_within_and_more_is_not() {
        let (old, again) = (runs("a", &[1000; 3]), runs("a", &[1000; 3]));
        for (value, expected) in [
            (1030, Verdict::Within),
            (1031, Verdict::Slower),
            (970, Verdict::Within),
            (969, Verdict::Faster),
        ] {
            assert_eq!(verdict(&old, &again, &runs("b", &[value; 3])), expected);
        }
    }

    #[test]
    fn a_host_that_differs_from_itself_gives_no_verdict() {
        let (old, new) = (runs("a", &[1000; 3]), runs("b", &[1000; 3]));
        let Verdict::None(why) = verdict(&old, &runs("a", &[1031; 3]), &new) else {
            unreachable!("a verdict on a noisy host");
        };
        assert!(why.contains("differs from itself"), "{why}");
    }

    #[test]
    fn a_run_that_does_not_count_is_no_run() {
        let (old, again) = (runs("a", &[1000; 3]), runs("a", &[1000; 3]));
        let mut new = runs("b", &[1000; 2]);
        new.push_str(&line("b", 1000, false));
        assert_eq!(
            verdict(&old, &again, &new),
            Verdict::None("2 runs of the set new count and 1 do not; it needs 3".to_string())
        );
    }

    #[test]
    fn the_old_sets_are_of_one_commit() {
        let new = runs("b", &[1000; 3]);
        assert!(matches!(
            verdict(&runs("a", &[1000; 3]), &runs("c", &[1000; 3]), &new),
            Verdict::None(_)
        ));
    }
}
