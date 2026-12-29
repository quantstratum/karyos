// SPDX-License-Identifier: Apache-2.0

//! The comparison of two builds (`karyos-bench fanout-compare`).
//!
//! The rule was set before the first run and its limit is not raised afterwards.
//! There are three sets of runs: the old build, the old build again, and the new
//! one. Two figures are judged, each by the median over the runs of a set: the
//! median time for each copy, and the sender time per copy. For each:
//!
//! - a set needs [`MIN_RUNS`] runs that count, and its largest value may be at most
//!   [`TOLERANCE_PERCENT`] above its smallest one;
//! - the medians of the two old sets may differ by at most as much.
//!
//! Otherwise the host is too noisy and there is **no verdict**. A new build that is
//! slower by one figure is slower. The records say which build made them and which
//! run they are of: files that share a run, name no clean commit or do not hold
//! three sets of two builds are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::report::field;
use crate::workloads::BenchError;

/// The largest difference that is no change, in percent.
pub const TOLERANCE_PERCENT: u64 = 3;

/// The fewest runs of a set, for each configuration.
pub const MIN_RUNS: usize = 3;

/// What has to be the same in the runs that are compared.
const KEY: [&str; 15] = [
    "kind",
    "destinations",
    "message",
    "messages",
    "warmup",
    "rate",
    "term",
    "receiver_threads",
    "sender_cpus",
    "receiver_cpus",
    "host",
    "cpu",
    "os",
    "profile",
    "build",
];

/// The figures that are judged, as a record and as a reader has them.
const FIGURES: [(&str, &str); 2] = [
    ("copy_p50_ps", "median time for each copy"),
    ("sender_ps_per_copy", "sender time per copy"),
];

/// The answer for one figure or one configuration.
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

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None(why) => write!(f, "no verdict: {why}"),
            Self::Within => write!(f, "within {TOLERANCE_PERCENT} percent"),
            Self::Slower => write!(f, "SLOWER by more than {TOLERANCE_PERCENT} percent"),
            Self::Faster => write!(f, "faster by more than {TOLERANCE_PERCENT} percent"),
        }
    }
}

/// The comparison of one figure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figure {
    /// Its name.
    pub name: &'static str,
    /// The median of the two sets of the old build together, in picoseconds.
    pub old: Option<u64>,
    /// That of the new one.
    pub new: Option<u64>,
    /// The answer by this figure.
    pub verdict: Verdict,
}

/// The comparison of one configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The configuration, as `name=value` pairs.
    pub key: String,
    /// Each figure.
    pub figures: Vec<Figure>,
    /// The answer: slower if one figure is, else none if one has none.
    pub verdict: Verdict,
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.key)?;
        for figure in &self.figures {
            if let (Some(old), Some(new)) = (figure.old, figure.new) {
                writeln!(f, "  {}: old {old} ps, new {new} ps", figure.name)?;
            }
            writeln!(f, "  {}: {}", figure.name, figure.verdict)?;
        }
        write!(f, "  {}", self.verdict)
    }
}

/// The runs of one configuration in one file.
#[derive(Default)]
struct Set {
    /// For each run that counts, its figures.
    runs: Vec<[u64; 2]>,
    /// Runs that do not count.
    left_out: usize,
}

/// A file of records.
struct Records {
    commit: String,
    runs: BTreeSet<String>,
    sets: BTreeMap<String, Set>,
}

fn read(name: &str, text: &str) -> Result<Records, BenchError> {
    let refuse = |why: String| BenchError(format!("the set {name}: {why}"));
    let mut commit: Option<String> = None;
    let mut runs = BTreeSet::new();
    let mut sets: BTreeMap<String, Set> = BTreeMap::new();
    for line in text.lines() {
        // A record of something else, such as a probe of the cell.
        if field(line, "kind").is_none() {
            continue;
        }
        let of = |field_name: &str| {
            field(line, field_name)
                .ok_or_else(|| refuse(format!("a record without \"{field_name}\"")))
        };
        let run = of("run")?;
        if !runs.insert(run.to_string()) {
            return Err(refuse(format!("the run {run} is there twice")));
        }
        let built = of("commit")?;
        if built.len() < 40 || !built.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(refuse(format!("the build is of no clean commit: {built}")));
        }
        if commit.get_or_insert_with(|| built.to_string()) != built {
            return Err(refuse("it mixes commits".to_string()));
        }
        let key = KEY
            .iter()
            .map(|name| of(name).map(|value| format!("{name}={value}")))
            .collect::<Result<Vec<_>, _>>()?;
        let set = sets.entry(key.join(" ")).or_default();
        let [first, second] = FIGURES.map(|(name, _)| field(line, name)?.parse::<u64>().ok());
        match (of("counts")?, first, second) {
            ("true", Some(first), Some(second)) => set.runs.push([first, second]),
            _ => set.left_out = set.left_out.saturating_add(1),
        }
    }
    Ok(Records {
        commit: commit.ok_or_else(|| refuse("no record of a fan-out".to_string()))?,
        runs,
        sets,
    })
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

/// Why the runs of a set cannot be judged.
fn unfit(name: &str, set: &Set, values: &[u64]) -> Option<String> {
    if values.len() < MIN_RUNS {
        return Some(format!(
            "{} runs of the set {name} count and {} do not; it needs {MIN_RUNS}",
            values.len(),
            set.left_out
        ));
    }
    let (least, most) = (values.iter().min()?, values.iter().max()?);
    differs(*least, *most).then(|| {
        format!(
            "the runs of the set {name} differ by more than {TOLERANCE_PERCENT} percent: {least} to {most} ps"
        )
    })
}

fn judge(at: usize, name: &'static str, [old, again, new]: [&Set; 3]) -> Figure {
    let of = |set: &Set| -> Vec<u64> {
        set.runs
            .iter()
            .filter_map(|run| run.get(at).copied())
            .collect()
    };
    let (first, second, third) = (of(old), of(again), of(new));
    let both = median(first.iter().chain(&second).copied().collect());
    let new_median = median(third.clone());
    let unfit = unfit("old", old, &first)
        .or_else(|| unfit("again", again, &second))
        .or_else(|| unfit("new", new, &third));
    let verdict = match (unfit, median(first), median(second), both, new_median) {
        (Some(why), ..) => Verdict::None(why),
        (None, Some(a), Some(b), ..) if differs(a, b) || differs(b, a) => Verdict::None(format!(
            "the old build differs from itself by more than {TOLERANCE_PERCENT} percent: {a} and {b} ps"
        )),
        (None, _, _, Some(old), Some(new)) if differs(old, new) && new > old => Verdict::Slower,
        (None, _, _, Some(old), Some(new)) if differs(old, new) => Verdict::Faster,
        (None, _, _, Some(_), Some(_)) => Verdict::Within,
        (None, ..) => Verdict::None("a set is empty".to_string()),
    };
    Figure {
        name,
        old: both,
        new: new_median,
        verdict,
    }
}

/// The answer of a configuration by those of its figures.
fn together(figures: &[Figure]) -> Verdict {
    let any = |wanted: &Verdict| figures.iter().any(|figure| figure.verdict == *wanted);
    if any(&Verdict::Slower) {
        return Verdict::Slower;
    }
    if let Some(none) = figures
        .iter()
        .find(|figure| matches!(figure.verdict, Verdict::None(_)))
    {
        return Verdict::None(format!("none by the {}", none.name));
    }
    if any(&Verdict::Faster) {
        Verdict::Faster
    } else {
        Verdict::Within
    }
}

/// Compares the records of `new` with those of `old` and `again`, two sets of one
/// build: a row for each configuration that any of them has.
///
/// # Errors
///
/// The files are not three sets of runs of two known builds.
pub fn compare(old: &str, again: &str, new: &str) -> Result<Vec<Row>, BenchError> {
    let (old, again, new) = (read("old", old)?, read("again", again)?, read("new", new)?);
    for (a, b) in [(&old, &again), (&old, &new), (&again, &new)] {
        if let Some(run) = a.runs.intersection(&b.runs).next() {
            return Err(BenchError(format!("the run {run} is in two sets")));
        }
    }
    if old.commit != again.commit {
        return Err(BenchError(
            "the two old sets are of different commits".to_string(),
        ));
    }
    if old.commit == new.commit {
        return Err(BenchError(
            "the old and the new build are of one commit".to_string(),
        ));
    }
    let keys: BTreeSet<&String> = [&old, &again, &new]
        .into_iter()
        .flat_map(|records| records.sets.keys())
        .collect();
    let none = Set::default();
    Ok(keys
        .into_iter()
        .map(|key| {
            let sets = [&old, &again, &new].map(|records| records.sets.get(key).unwrap_or(&none));
            let figures: Vec<Figure> = FIGURES
                .iter()
                .enumerate()
                .map(|(at, (_, name))| judge(at, name, sets))
                .collect();
            Row {
                key: key.clone(),
                verdict: together(&figures),
                figures,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A record of run `id`, with both figures.
    fn line(id: &str, commit: &str, [copy, total]: [u64; 2], counts: bool) -> String {
        let mut fields: Vec<String> = KEY.iter().map(|name| format!("\"{name}\":\"x\"")).collect();
        fields.push(format!("\"run\":\"{id}\",\"commit\":\"{commit}\""));
        fields.push(format!("\"counts\":{counts},\"copy_p50_ps\":{copy}"));
        fields.push(format!("\"sender_ps_per_copy\":{total}"));
        format!("{{{}}}\n", fields.join(","))
    }

    /// The set `name`, one run for each pair of figures.
    fn set(name: &str, commit: &str, runs: &[[u64; 2]]) -> String {
        runs.iter()
            .enumerate()
            .map(|(at, run)| line(&format!("{name}{at}"), commit, *run, true))
            .collect()
    }

    fn flat(name: &str, commit: &str, value: u64) -> String {
        set(name, commit, &[[value; 2]; 3])
    }

    fn verdict(old: &str, again: &str, new: &str) -> Verdict {
        let mut rows = compare(old, again, new).unwrap();
        assert_eq!(rows.len(), 1);
        rows.remove(0).verdict
    }

    fn refused(old: &str, again: &str, new: &str) -> String {
        compare(old, again, new).unwrap_err().0
    }

    #[test]
    fn three_percent_is_within_and_more_is_not() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        for (value, expected) in [
            (1030, Verdict::Within),
            (1031, Verdict::Slower),
            (970, Verdict::Within),
            (969, Verdict::Faster),
        ] {
            assert_eq!(verdict(&old, &again, &flat("n", B, value)), expected);
        }
    }

    /// Work moved out of the cycles that send leaves the first figure as it was or
    /// better: the second one decides.
    #[test]
    fn slower_by_one_figure_is_slower() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        for run in [[900, 1100], [1100, 900], [1000, 1031]] {
            let new = set("n", B, &[run; 3]);
            assert_eq!(verdict(&old, &again, &new), Verdict::Slower, "{run:?}");
        }
        // Also when the other one is too noisy to say.
        let new = set("n", B, &[[800, 1100], [1000, 1100], [1200, 1100]]);
        assert_eq!(verdict(&old, &again, &new), Verdict::Slower);
    }

    #[test]
    fn a_host_that_differs_from_itself_gives_no_verdict() {
        let rows = compare(
            &flat("o", A, 1000),
            &flat("a", A, 1031),
            &flat("n", B, 1000),
        )
        .unwrap();
        let why = rows.first().unwrap().to_string();
        assert!(why.contains("differs from itself"), "{why}");
        assert!(matches!(rows.first().unwrap().verdict, Verdict::None(_)));
    }

    /// The case of the review: equal old medians and a new one 4 percent away, in
    /// sets that spread by half. Each set is held to it, the new one too.
    #[test]
    fn a_set_that_spreads_gives_no_verdict() {
        let wide = [[800; 2], [1000; 2], [1200; 2]];
        let new = [[800; 2], [1040; 2], [1200; 2]];
        let (old, again) = (set("o", A, &wide), set("a", A, &wide));
        let none = |verdict| matches!(verdict, Verdict::None(_));
        assert!(none(verdict(&old, &again, &set("n", B, &new))));
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        assert!(none(verdict(&old, &again, &set("n", B, &new))));
        assert!(none(verdict(
            &old,
            &set("a", A, &wide),
            &flat("n", B, 1000)
        )));
    }

    #[test]
    fn a_run_that_does_not_count_is_no_run() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        let mut new = set("n", B, &[[1000; 2]; 2]);
        new.push_str(&line("n2", B, [1000; 2], false));
        let row = compare(&old, &again, &new).unwrap().remove(0).to_string();
        assert!(
            row.contains("2 runs of the set new count and 1 do not; it needs 3"),
            "{row}"
        );
    }

    #[test]
    fn runs_are_counted_once() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        let new = flat("n", B, 1000);
        assert!(refused(&old, &old, &new).contains("in two sets"));
        assert!(refused(&old, &again, &old).contains("in two sets"));
        let twice = line("n0", B, [1000; 2], true).repeat(3);
        assert!(refused(&old, &again, &twice).contains("twice"));
    }

    #[test]
    fn builds_are_known_and_two() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        assert!(refused(&old, &again, &flat("n", A, 1000)).contains("one commit"));
        assert!(refused(&old, &flat("a", B, 1000), &flat("n", B, 1000)).contains("different"));
        for commit in ["unknown", "", "34dba068", &format!("{B}+changed")] {
            let why = refused(&old, &again, &flat("n", commit, 1000));
            assert!(why.contains("no clean commit"), "{why}");
        }
        let mixed = flat("n", B, 1000) + &line("m", A, [1000; 2], true);
        assert!(refused(&old, &again, &mixed).contains("mixes"));
        assert!(refused(&old, &again, "").contains("no record"));
    }
}
