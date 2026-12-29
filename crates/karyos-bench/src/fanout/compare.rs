// SPDX-License-Identifier: Apache-2.0

//! The comparison of two builds (`karyos-bench fanout-compare`).
//!
//! The rule was set before the first run and its limit is not raised afterwards.
//! There are three sets of runs: the old build, the old build again, and the new
//! one. Each figure is judged by its median over the runs of a set: the median time
//! for each copy, the sender time per copy and, at `--rate max` only, the whole
//! sender time per copy ([`super`] says why). For each:
//!
//! - a set needs [`MIN_RUNS`] runs that count, and its largest value may be at most
//!   [`TOLERANCE_PERCENT`] above its smallest one;
//! - the medians of the two old sets may differ by at most as much.
//!
//! If one figure fails this, the host is too noisy and the configuration gets **no
//! verdict**; what the other figures say is still shown. Otherwise a new build that
//! is slower by one figure is slower.
//!
//! What a build does itself, its interrupts for example, can make its runs count less
//! often, and then those that count are a selection. So a configuration gets no
//! verdict either if its sets have not as many runs as each other, or if one lost over
//! [`MAX_LOST_APART`] more of them than another one. How many runs of each set count
//! and why the others do not is always shown.
//!
//! The records say which build made them and which run they are of. A file is
//! refused as a whole if a line is not one record with every field that a run
//! writes (`FIELDS`, `COUNTED`, `CLOSED`), or if it names no clean commit, no
//! host or no processor, or a build that is not for timing. A run that counts has to
//! agree with its own reason, duration, load of others, copies, order of the
//! quantiles for each copy, cycle times and copies after a close; other values are
//! not checked. Files that share a run or are not three sets of two builds are
//! refused too.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::{Kind, MIN_MEASURED, quiet};
use crate::analyze::{Json, Object, parse_object};
use crate::workloads::BenchError;

/// The largest difference that is no change, in percent.
pub const TOLERANCE_PERCENT: u64 = 3;

/// The fewest runs of a set, for each configuration.
pub const MIN_RUNS: usize = 3;

/// The most that the numbers of runs that do not count may differ by between two
/// sets of a configuration.
pub const MAX_LOST_APART: usize = 1;

/// What has to be the same in the runs that are compared: numbers and strings.
const NUMBERS: [&str; 6] = [
    "destinations",
    "message",
    "messages",
    "warmup",
    "term",
    "receiver_threads",
];
const STRINGS: [&str; 12] = [
    "kind",
    "rate",
    "sender_cpus",
    "receiver_cpus",
    "others_on",
    "host",
    "cpu",
    "os",
    "arch",
    "environment",
    "profile",
    "build",
];

/// The fields of every record, besides those of [`NUMBERS`] and [`STRINGS`].
pub(super) const FIELDS: [&str; 13] = [
    "run",
    "commit",
    "counts",
    "decides_a_target",
    "copies",
    "measured_ns",
    "datagrams_per_second",
    "cycles_worked",
    "cycles_worked_ns",
    "cycles_idle",
    "cycles_idle_ns",
    "sender_cpu_ns",
    "rejected",
];

/// Those that a run has once it measured something, as each that counts did.
pub(super) const COUNTED: [&str; 23] = [
    "copy_p50_ps",
    "copy_p99_ps",
    "copy_p999_ps",
    "copy_max_ps",
    "backend_p50_ps",
    "backend_p99_ps",
    "backend_p999_ps",
    "backend_max_ps",
    "spread_p50_ns",
    "spread_p99_ns",
    "spread_p999_ns",
    "spread_max_ns",
    "last_p50_ns",
    "last_p99_ns",
    "last_p999_ns",
    "last_max_ns",
    "sender_ps_per_copy",
    "sender_whole_ps_per_copy",
    "others_counted_percent",
    "others_host_percent",
    "others_system_percent",
    "others_steal_percent",
    "others_interrupts_percent",
];

/// Those of the close, which a guarded run that counts has besides.
pub(super) const CLOSED: [&str; 4] = [
    "close_queued",
    "close_applied_ns",
    "close_effective_ns",
    "close_late_copies",
];

/// The names of the fields of a record.
pub(super) fn names(counts: bool, guarded: bool) -> impl Iterator<Item = &'static str> {
    let when = |wanted: bool, names: &'static [&'static str]| if wanted { names } else { &[] };
    NUMBERS
        .iter()
        .chain(&STRINGS)
        .chain(&FIELDS)
        .chain(when(counts, &COUNTED))
        .chain(when(counts && guarded, &CLOSED))
        .copied()
}

/// The only build that is timed ([`crate::wire::stage::BUILD`]).
pub(super) const TIMING: &str = "timing";

/// The figures that are judged, as a reader has them. The last one is judged at
/// `--rate max` only.
const FIGURES: [&str; 3] = [
    "median time for each copy",
    "sender time per copy",
    "whole sender time per copy",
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
    /// For each set, how many runs count and why the others do not.
    pub sets: [String; 3],
    /// Each figure.
    pub figures: Vec<Figure>,
    /// The answer: none if one figure has none or the sets lost very different
    /// numbers of runs, else slower if one is.
    pub verdict: Verdict,
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.key)?;
        for set in &self.sets {
            writeln!(f, "  {set}")?;
        }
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
    /// For each run that counts, its [`FIGURES`].
    runs: Vec<[u64; 3]>,
    /// How many runs do not count, for each reason.
    left_out: BTreeMap<String, usize>,
}

impl Set {
    fn lost(&self) -> usize {
        self.left_out.values().sum()
    }

    /// What a reader has to know of the runs of the set `name`.
    fn tally(&self, name: &str) -> String {
        let why: Vec<String> = self
            .left_out
            .iter()
            .map(|(why, runs)| format!("{why} ({runs})"))
            .collect();
        let why = if why.is_empty() {
            String::new()
        } else {
            format!(": {}", why.join("; "))
        };
        format!(
            "set {name}: {} runs count, {} do not{why}",
            self.runs.len(),
            self.lost()
        )
    }
}

/// A file of records.
pub(super) struct Records {
    commit: String,
    runs: BTreeSet<String>,
    sets: BTreeMap<String, Set>,
}

/// One record.
struct Record {
    run: String,
    commit: String,
    key: String,
    /// Why it does not count, for a run that does not.
    figures: Result<[u64; 3], String>,
}

/// The record of a line; `None` for one of the cell.
fn record(line: &str) -> Result<Option<Record>, BenchError> {
    let refuse = |why: String| Err(BenchError(why));
    let object = Object(parse_object(line)?);
    if object.string("probe").is_ok_and(|probe| probe == "cell") {
        return Ok(None);
    }
    let commit = object.string("commit")?;
    let hash = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if ![40, 64].contains(&commit.len()) || !commit.bytes().all(hash) {
        return refuse(format!("the build is of no clean commit: {commit}"));
    }
    if object.string("build")? != TIMING {
        return refuse("the build is not one for timing".to_string());
    }
    for name in ["run", "host", "cpu", "environment"] {
        if ["", "unknown"].contains(&object.string(name)?) {
            return refuse(format!("{name} is not known"));
        }
    }
    let mut key = Vec::with_capacity(NUMBERS.len().saturating_add(STRINGS.len()));
    for name in STRINGS {
        key.push(format!("{name}={}", object.string(name)?));
    }
    for name in NUMBERS {
        key.push(format!("{name}={}", object.number(name)?));
    }
    let counts = object.boolean("counts")?;
    if counts != object.string("rejected")?.is_empty() || object.boolean("decides_a_target")? {
        return refuse("the record contradicts itself on what it is worth".to_string());
    }
    let guarded = object.string("kind")? == Kind::Guarded.name();
    for name in names(counts, guarded) {
        let _ = object.get(name)?;
    }
    Ok(Some(Record {
        run: object.string("run")?.to_string(),
        commit: commit.to_string(),
        key: key.join(" "),
        figures: if counts {
            Ok(figures(&object)?)
        } else {
            Err(object.string("rejected")?.to_string())
        },
    }))
}

/// The figures of a run that says it counts, if the rest of its record agrees.
fn figures(object: &Object) -> Result<[u64; 3], BenchError> {
    let refuse = |why: &str| BenchError(format!("a run that counts, but {why}"));
    if u128::from(object.number("measured_ns")?) < MIN_MEASURED.as_nanos() {
        return Err(refuse("it was too short"));
    }
    let others = match object.get("others_counted_percent")? {
        Json::Raw(raw) => raw.parse::<f64>().ok(),
        _ => None,
    };
    if !others.is_some_and(|percent| (0.0..=quiet::LIMIT_PERCENT).contains(&percent)) {
        return Err(refuse("the host was not quiet"));
    }
    if !limited_where_it_ran(object)? {
        return Err(refuse("others were not looked at where it ran"));
    }
    let destinations = object.number("destinations")?;
    let of = |messages: u64| messages.checked_mul(destinations);
    let messages = object.number("messages")?;
    let all = messages.checked_add(object.number("warmup")?).and_then(of);
    if all != Some(object.number("copies")?) {
        return Err(refuse("its copies are not those of its messages"));
    }
    let worked = object.number("cycles_worked_ns")?;
    let whole = worked.checked_add(object.number("cycles_idle_ns")?);
    let each = |ns: u64| ns.checked_mul(1000)?.checked_div(of(messages)?);
    let sender = object.number("sender_ps_per_copy")?;
    let sender_whole = object.number("sender_whole_ps_per_copy")?;
    if each(worked) != Some(sender) || whole.and_then(each) != Some(sender_whole) {
        return Err(refuse("its sender times are not those of its cycles"));
    }
    let copy = object.number("copy_p50_ps")?;
    let quantiles = [
        copy,
        object.number("copy_p99_ps")?,
        object.number("copy_p999_ps")?,
        object.number("copy_max_ps")?,
    ];
    if !quantiles.is_sorted() {
        return Err(refuse("its times for each copy are not in order"));
    }
    if object.get("close_late_copies").is_ok() && object.number("close_late_copies")? > 0 {
        return Err(refuse("a copy left after its close"));
    }
    Ok([copy, sender, sender_whole])
}

/// Whether the record has the place of each thread, and the limit on others was on the
/// whole host or on processors that include them all.
fn limited_where_it_ran(object: &Object) -> Result<bool, BenchError> {
    let on = object.string("others_on")?;
    let receivers = object.string("receiver_cpus")?.split('|');
    let threads = u64::try_from(receivers.clone().count()).ok();
    if threads != Some(object.number("receiver_threads")?) {
        return Ok(false);
    }
    let mut places = receivers.chain([object.string("sender_cpus")?]);
    if on == quiet::HOST {
        return Ok(true);
    }
    let on = quiet::cores(on).unwrap_or_default();
    Ok(places.all(|place| place.parse().is_ok_and(|core: usize| on.contains(&core))))
}

/// The records of the set `name`.
pub(super) fn read(name: &str, text: &str) -> Result<Records, BenchError> {
    let refuse = |why: String| BenchError(format!("the set {name}: {why}"));
    let mut commit: Option<String> = None;
    let mut runs = BTreeSet::new();
    let mut sets: BTreeMap<String, Set> = BTreeMap::new();
    for (line, number) in text.lines().zip(1u64..) {
        let found = record(line).map_err(|cause| refuse(format!("line {number}: {}", cause.0)))?;
        let Some(found) = found else {
            continue;
        };
        if commit.get_or_insert_with(|| found.commit.clone()) != &found.commit {
            return Err(refuse("it mixes commits".to_string()));
        }
        let set = sets.entry(found.key).or_default();
        match found.figures {
            Ok(figures) => set.runs.push(figures),
            Err(why) => {
                let runs = set.left_out.entry(why).or_default();
                *runs = runs.saturating_add(1);
            }
        }
        if let Some(run) = runs.replace(found.run) {
            return Err(refuse(format!("the run {run} is there twice")));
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
            set.lost()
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

/// Why the runs that count can be a selection that is not the same in each set.
fn uneven(sets: [&Set; 3]) -> Option<String> {
    let lost = sets.map(Set::lost);
    let all = sets.map(|set| set.runs.len().saturating_add(set.lost()));
    let apart = |of: [usize; 3]| {
        let (least, most) = (of.iter().min(), of.iter().max());
        most.zip(least)
            .map_or(0, |(most, least)| most.abs_diff(*least))
    };
    let list = |[old, again, new]: [usize; 3]| format!("{old} (old), {again} (again), {new} (new)");
    if apart(all) > 0 {
        return Some(format!("the sets have not as many runs: {}", list(all)));
    }
    (apart(lost) > MAX_LOST_APART).then(|| {
        format!(
            "the runs that do not count differ by more than {MAX_LOST_APART} between the sets: {}",
            list(lost)
        )
    })
}

/// The answer of a configuration by those of its figures. Noise in one of them
/// leaves none: a host that is too noisy for one is not trusted for the others.
fn together(figures: &[Figure]) -> Verdict {
    if let Some(none) = figures
        .iter()
        .find(|figure| matches!(figure.verdict, Verdict::None(_)))
    {
        return Verdict::None(format!("none by the {}", none.name));
    }
    let any = |wanted: &Verdict| figures.iter().any(|figure| figure.verdict == *wanted);
    [Verdict::Slower, Verdict::Faster]
        .into_iter()
        .find(any)
        .unwrap_or(Verdict::Within)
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
            let saturated = key.split(' ').any(|pair| pair == "rate=max");
            let figures: Vec<Figure> = FIGURES
                .iter()
                .enumerate()
                .take(if saturated { 3 } else { 2 })
                .map(|(at, name)| judge(at, name, sets))
                .collect();
            Row {
                key: key.clone(),
                sets: [
                    sets[0].tally("old"),
                    sets[1].tally("again"),
                    sets[2].tally("new"),
                ],
                verdict: uneven(sets).map_or_else(|| together(&figures), Verdict::None),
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

    /// A record of run `id` at `--rate max`, with its three figures. Of 1000 copies,
    /// so that ns of all are ps of each.
    fn line(id: &str, commit: &str, [copy, sender, whole]: [u64; 3]) -> String {
        let idle = whole - sender;
        // What the comparison only asks to be there.
        let rest: String = COUNTED
            .iter()
            .filter(|name| !name.starts_with("copy_") && !name.starts_with("sender_"))
            .filter(|name| **name != "others_counted_percent")
            .map(|name| format!("\"{name}\":1,"))
            .collect();
        format!(
            "{{\"kind\":\"fanout\",\"run\":\"{id}\",\"commit\":\"{commit}\",\"destinations\":4,\
             \"message\":1024,\"messages\":250,\"warmup\":25,\"rate\":\"max\",\"term\":65536,\
             \"receiver_threads\":4,\"sender_cpus\":\"0-3,8\",\"receiver_cpus\":\"1|2|3|4\",\
             \"others_on\":\"host\",\"host\":\"h\",\"cpu\":\"c 1\",\"os\":\"linux\",\"arch\":\"x86_64\",\"profile\":\"release\",\
             \"build\":\"timing\",\"environment\":\"E1 ineligible\",\"counts\":true,\
             \"decides_a_target\":false,\"copies\":1100,\"measured_ns\":2000000000,\
             \"cycles_worked_ns\":{sender},\"cycles_idle_ns\":{idle},\"cycles_worked\":1,\
             \"cycles_idle\":1,\"datagrams_per_second\":1,\"sender_cpu_ns\":null,{rest}\
             \"copy_p50_ps\":{copy},\"copy_p99_ps\":{copy},\"copy_p999_ps\":{copy},\
             \"copy_max_ps\":{copy},\
             \"sender_ps_per_copy\":{sender},\"sender_whole_ps_per_copy\":{whole},\
             \"others_counted_percent\":10.0,\"rejected\":\"\"}}\n"
        )
    }

    /// The set `name`, one run for each three figures.
    fn set(name: &str, commit: &str, runs: &[[u64; 3]]) -> String {
        runs.iter()
            .enumerate()
            .map(|(at, run)| line(&format!("{name}{at}"), commit, *run))
            .collect()
    }

    fn flat(name: &str, commit: &str, value: u64) -> String {
        set(name, commit, &[[value; 3]; 3])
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
    /// better, and work that no cycle reports leaves the second one: each decides.
    #[test]
    fn slower_by_one_figure_is_slower() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        for run in [[900, 1100, 1100], [1100, 900, 900], [1000, 1000, 1031]] {
            let new = set("n", B, &[run; 3]);
            assert_eq!(verdict(&old, &again, &new), Verdict::Slower, "{run:?}");
        }
    }

    /// At a pace the whole sender time is mostly that of waiting.
    #[test]
    fn the_whole_sender_time_is_judged_at_the_full_rate_only() {
        let paced = |text: String| text.replace("\"rate\":\"max\"", "\"rate\":\"2000\"");
        let [old, again] = ["o", "a"].map(|name| paced(flat(name, A, 1000)));
        let new = paced(set("n", B, &[[1000, 1000, 2000]; 3]));
        let row = compare(&old, &again, &new).unwrap().remove(0);
        assert_eq!((row.figures.len(), row.verdict), (2, Verdict::Within));
    }

    /// The case of the second review: a stable regression by one figure, and noise
    /// in another one. It stays in sight and is no verdict.
    #[test]
    fn noise_in_one_figure_leaves_no_verdict() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        let noisy = [[800, 1100, 1100], [1000, 1100, 1100], [1200, 1100, 1100]];
        let mut rows = compare(&old, &again, &set("n", B, &noisy)).unwrap();
        let row = rows.remove(0);
        assert!(matches!(row.verdict, Verdict::None(_)), "{row}");
        let sender = row.figures.get(1).unwrap();
        assert_eq!(sender.verdict, Verdict::Slower);
        assert!(row.to_string().contains("sender time per copy: SLOWER"));
        // The same when the old build disagrees with itself by one figure.
        let again = set("a", A, &[[1031, 1000, 1000]; 3]);
        let new = set("n", B, &[[1000, 1100, 1100]; 3]);
        assert!(matches!(verdict(&old, &again, &new), Verdict::None(_)));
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
        let wide = [[800; 3], [1000; 3], [1200; 3]];
        let new = [[800; 3], [1040; 3], [1200; 3]];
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
        let rejected = line("n2", B, [1000; 3])
            .replace("\"counts\":true", "\"counts\":false")
            .replace("\"rejected\":\"\"", "\"rejected\":\"1 repairs\"");
        let new = set("n", B, &[[1000; 3]; 2]) + &rejected;
        let row = compare(&old, &again, &new).unwrap().remove(0).to_string();
        assert!(
            row.contains("2 runs of the set new count and 1 do not; it needs 3"),
            "{row}"
        );
    }

    /// The runs of each set are always shown. Sets that lost one run more than another
    /// one can be compared, and with two the runs that count are a selection.
    #[test]
    fn sets_that_lose_very_different_numbers_give_no_verdict() {
        let five = |name: &str, commit, lost: usize| -> String {
            let mut lines: Vec<String> = set(name, commit, &[[1000; 3]; 5])
                .lines()
                .map(str::to_string)
                .collect();
            for (at, line) in lines.iter_mut().take(lost).enumerate() {
                let why = ["the host was not quiet", "1 repairs"][at % 2];
                *line = line
                    .replace("\"counts\":true", "\"counts\":false")
                    .replace("\"rejected\":\"\"", &format!("\"rejected\":\"{why}\""));
            }
            lines.join("\n")
        };
        for (lost, none) in [
            ([0, 0, 0], false),
            ([1, 2, 2], false),
            ([2, 2, 1], false),
            ([0, 0, 2], true),
            ([2, 0, 1], true),
        ] {
            let [old, again, new] = lost;
            let mut rows =
                compare(&five("o", A, old), &five("a", A, again), &five("n", B, new)).unwrap();
            let row = rows.remove(0);
            assert_eq!(matches!(row.verdict, Verdict::None(_)), none, "{row}");
            let shown = row.to_string();
            assert!(
                shown.contains(&format!("set new: {} runs count, {new} do not", 5 - new)),
                "{shown}"
            );
            if new == 2 {
                assert!(
                    shown.contains("do not: 1 repairs (1); the host was not quiet (1)"),
                    "{shown}"
                );
            }
        }
        // A set that was cut short.
        let (old, again) = (five("o", A, 0), five("a", A, 0));
        let short = compare(&old, &again, &flat("n", B, 1000))
            .unwrap()
            .remove(0);
        assert!(short.to_string().contains("not as many runs"), "{short}");
    }

    #[test]
    fn runs_are_counted_once() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        let new = flat("n", B, 1000);
        assert!(refused(&old, &old, &new).contains("in two sets"));
        assert!(refused(&old, &again, &old).contains("in two sets"));
        let twice = line("n0", B, [1000; 3]).repeat(3);
        assert!(refused(&old, &again, &twice).contains("twice"));
    }

    #[test]
    fn builds_are_known_and_two() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        assert!(refused(&old, &again, &flat("n", A, 1000)).contains("one commit"));
        assert!(refused(&old, &flat("a", B, 1000), &flat("n", B, 1000)).contains("different"));
        for commit in [
            "unknown",
            "",
            "34dba068",
            &format!("{B}+changed"),
            &format!("{A}b"),
            &A.to_uppercase(),
        ] {
            let why = refused(&old, &again, &flat("n", commit, 1000));
            assert!(why.contains("no clean commit"), "{why}");
        }
        let mixed = flat("n", B, 1000) + &line("m", A, [1000; 3]);
        assert!(refused(&old, &again, &mixed).contains("mixes"));
        assert!(refused(&old, &again, "").contains("no record"));
    }

    /// A run whose threads were all pinned is limited on processors that include
    /// theirs.
    #[test]
    fn a_pinned_run_was_looked_at_where_it_ran() {
        let good = line("n0", B, [1000, 1000, 1500])
            .replace("\"sender_cpus\":\"0-3,8\"", "\"sender_cpus\":\"8\"")
            .replace("\"others_on\":\"host\"", "\"others_on\":\"1,2,3,4,8,9\"");
        assert!(read("x", &good).is_ok());
        // One of the four receiver threads has no place in the record.
        for places in ["1|2|3", "1|2|3|4|4"] {
            let bad = good.replace("\"1|2|3|4\"", &format!("\"{places}\""));
            assert_ne!(bad, good);
            assert!(read("x", &bad).is_err(), "{places}");
        }
        for on in ["1,2,3,8,9", "1,2,3,4,9", "unknown"] {
            let bad = good.replace("1,2,3,4,8,9", on);
            assert!(read("x", &bad).is_err(), "{on}");
        }
    }

    /// A record is whole, one for each line, and agrees with itself.
    #[test]
    fn a_record_that_cannot_be_trusted_is_refused() {
        let good = line("n0", B, [1000, 1000, 1500]);
        let good = good.trim_end();
        assert!(read("x", good).is_ok());
        // The probe of the cell may be in the file.
        assert!(read("x", &format!("{good}\n{{\"probe\":\"cell\"}}")).is_ok());
        for (from, to) in [
            ("\"counts\":true", "\"counts\":\"true\""),
            ("\"counts\":true", "\"counts\":true,\"counts\":true"),
            ("\"counts\":true", "\"counts\":false"),
            (
                "\"rejected\":\"\"",
                "\"rejected\":\"the host was not quiet\"",
            ),
            ("\"decides_a_target\":false", "\"decides_a_target\":true"),
            ("\"measured_ns\":2000000000", "\"measured_ns\":1999999999"),
            ("_percent\":10.0", "_percent\":10.1"),
            ("_percent\":10.0", "_percent\":NaN"),
            // The sender could run on more than these.
            ("\"others_on\":\"host\"", "\"others_on\":\"0-4,8\""),
            ("\"others_on\":\"host\"", "\"others_on\":\"\""),
            ("\"copies\":1100", "\"copies\":1099"),
            ("\"cycles_worked_ns\":1000", "\"cycles_worked_ns\":1001"),
            ("\"cycles_idle_ns\":500", "\"cycles_idle_ns\":400"),
            ("\"copy_p50_ps\":1000", "\"copy_p50_ps\":1100"),
            ("\"copy_max_ps\":1000", "\"copy_max_ps\":999"),
            ("\"messages\":250", "\"messages\":\"250\""),
            ("\"host\":\"h\"", "\"host\":\"unknown\""),
            ("\"cpu\":\"c 1\"", "\"cpu\":\"unknown\""),
            ("\"build\":\"timing\"", "\"build\":\"timing+synthetic\""),
            ("\"build\":\"timing\"", "\"build\":\"alloc-count\""),
        ] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good, "{from}");
            assert!(read("x", &bad).is_err(), "{to}");
        }
        // Cut off, and with the next record after it on its line.
        let half = good.get(..200).unwrap();
        assert!(read("x", half).is_err());
        assert!(read("x", &format!("{half}{good}")).is_err());
        assert!(read("x", &format!("{good}{good}")).is_err());
    }

    /// `line` without the field `name`.
    fn without(line: &str, name: &str) -> String {
        let fields: Vec<String> = parse_object(line)
            .unwrap()
            .into_iter()
            .filter(|(known, _)| known != name)
            .map(|(known, value)| match value {
                Json::Str(text) => format!("\"{known}\":\"{text}\""),
                Json::Raw(raw) => format!("\"{known}\":{raw}"),
                Json::List(_) => unreachable!("a record has no list"),
            })
            .collect();
        format!("{{{}}}", fields.join(","))
    }

    #[test]
    fn a_record_without_one_of_its_fields_is_refused() {
        let good = line("n0", B, [1000, 1000, 1500]);
        let closed = CLOSED.map(|name| format!("\"{name}\":0,")).concat();
        let guarded = good
            .replace("\"kind\":\"fanout\",", "\"kind\":\"guarded\",")
            .replace("\"rejected\"", &format!("{closed}\"rejected\""));
        for (line, is_guarded) in [(&good, false), (&guarded, true)] {
            assert!(read("x", &without(line, "none")).is_ok());
            for name in names(true, is_guarded) {
                assert!(read("x", &without(line, name)).is_err(), "{name}");
            }
        }
        // A copy after the close, in a run that says it counts.
        let late = guarded.replace("\"close_late_copies\":0", "\"close_late_copies\":1");
        assert_ne!(late, guarded);
        assert!(read("x", &late).is_err());
        // One that does not count may have measured nothing.
        let mut rejected = good
            .replace("\"counts\":true", "\"counts\":false")
            .replace("\"rejected\":\"\"", "\"rejected\":\"stalled\"");
        for name in COUNTED {
            rejected = without(&rejected, name);
        }
        assert!(read("x", &rejected).is_ok());
        assert!(read("x", &without(&rejected, "measured_ns")).is_err());
    }

    /// Records of one host in another environment are of another configuration.
    #[test]
    fn environments_are_not_mixed() {
        let (old, again) = (flat("o", A, 1000), flat("a", A, 1000));
        for (from, to) in [("E1 ineligible", "E4 non-decision"), ("x86_64", "aarch64")] {
            let new = flat("n", B, 1000).replace(from, to);
            let rows = compare(&old, &again, &new).unwrap();
            assert_eq!(rows.len(), 2);
            assert!(
                rows.iter()
                    .all(|row| matches!(row.verdict, Verdict::None(_)))
            );
        }
    }
}
