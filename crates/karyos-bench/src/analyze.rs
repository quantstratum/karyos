// SPDX-License-Identifier: Apache-2.0

//! The analysis of a `measure` output directory (`quantstratum-docs:
//! karyos/design/measurement-harness.md` 5.4): it reads `measure.json`,
//! `results.jsonl`, the raw samples and the preflight snapshots, decides
//! every point with `decision.rs`, and writes `report.md` and
//! `analysis.json` beside them.
//!
//! - The directory must cite manifest [`VERSION`] with [`MANIFEST_SHA256`];
//!   any other hash is refused (coordinator, ACS 15349).
//! - The plan is expanded again from `measure.json`, and every line of
//!   `results.jsonl` must be the planned run of its index.
//! - Each run's decision samples are the per-message sum of its send and
//!   receive stages (M-5a, `samples::combine`); W5 samples are expanded to
//!   exactly `N` messages (`plan::keep_n`, ACS 15286).
//! - The configurations are `trusted`, the baseline, and the two sides it
//!   compares, `a` and `b` in plan order (ACS 15349).
//! - A point with a failed run is Not demonstrated. A run's functional
//!   reasons, and any preflight drift from the first snapshot or from the
//!   previous run, block a decision grade in addition to `decision::grade`.

use std::fmt::Write as _;
use std::path::Path;

use crate::decision::{
    self, Attempt, Cause, Config, DECISION_METHOD, DecisionSet, Environment, Grade, GradeInputs,
    Outcome, Overall, PointInput, PointResult, Side, TieBreak, TieBreakInput, Verdict,
};
use crate::env::Ineligible;
use crate::manifest::{EMax, Fanout, MANIFEST_SHA256, MtuRule, Point, VERSION, primary};
use crate::plan::{self, INSUFFICIENT, Plan, PlanOptions, PlannedRun};
use crate::preflight;
use crate::samples::{self, MISSING, Stage};
use crate::stats::{self, BootstrapSpec, Resampling};
use crate::workloads::BenchError;

/// The seed handed to the interval method. It is recorded only for a
/// method that draws random numbers: the run-level Welch t interval is
/// deterministic, and a recorded but unused seed would suggest a
/// reproducibility input that does not exist (ACS 15356).
pub const SEED: u64 = 0x6b61_7279_6f73_2e38;

/// The seed to record: `None` for a deterministic method.
#[must_use]
pub fn recorded_seed() -> Option<u64> {
    (DECISION_METHOD != Resampling::RunWelchT).then_some(SEED)
}

/// The seed as the report states it.
fn seed_text() -> String {
    recorded_seed().map_or_else(
        || "seed: none (RunWelchT is deterministic)".to_string(),
        |seed| format!("seed {seed:#x}"),
    )
}

/// The baseline configuration's name.
const BASELINE: &str = "trusted";

/// One value of a flat JSON object as `measure` writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Json {
    /// A string, unescaped.
    Str(String),
    /// A list of strings.
    List(Vec<String>),
    /// A number, boolean or null, as written.
    Raw(String),
}

/// A cursor over one JSON line.
struct Cursor<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl Cursor<'_> {
    fn bad(&self, what: &str) -> BenchError {
        BenchError(format!("malformed JSON: {what}"))
    }

    fn expect(&mut self, c: char) -> Result<(), BenchError> {
        (self.chars.next() == Some(c))
            .then_some(())
            .ok_or_else(|| self.bad(&format!("expected {c}")))
    }

    fn string(&mut self) -> Result<String, BenchError> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self.chars.next().ok_or_else(|| self.bad("open string"))? {
                '"' => return Ok(out),
                '\\' => match self.chars.next().ok_or_else(|| self.bad("escape"))? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = (0..4).filter_map(|_| self.chars.next()).collect();
                        if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                            return Err(self.bad("\\u needs four hex digits"));
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| self.bad("\\u"))?;
                        out.push(char::from_u32(code).ok_or_else(|| self.bad("\\u"))?);
                    }
                    other => return Err(self.bad(&format!("unknown escape \\{other}"))),
                },
                c => out.push(c),
            }
        }
    }

    fn value(&mut self) -> Result<Json, BenchError> {
        match self.chars.peek() {
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('[') => {
                self.expect('[')?;
                let mut items = Vec::new();
                if self.chars.peek() == Some(&']') {
                    self.expect(']')?;
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(match self.value()? {
                        Json::Str(text) | Json::Raw(text) => text,
                        Json::List(_) => return Err(self.bad("nested list")),
                    });
                    match self.chars.next() {
                        Some(',') => {}
                        Some(']') => return Ok(Json::List(items)),
                        _ => return Err(self.bad("list")),
                    }
                }
            }
            _ => {
                let mut raw = String::new();
                while let Some(&c) = self.chars.peek() {
                    if c == ',' || c == '}' || c == ']' {
                        break;
                    }
                    raw.push(c);
                    self.chars.next();
                }
                if raw.is_empty() {
                    return Err(self.bad("empty value"));
                }
                Ok(Json::Raw(raw))
            }
        }
    }
}

/// The fields of one flat JSON object line.
pub(crate) fn parse_object(line: &str) -> Result<Vec<(String, Json)>, BenchError> {
    let mut cursor = Cursor {
        chars: line.trim().chars().peekable(),
    };
    cursor.expect('{')?;
    let mut fields: Vec<(String, Json)> = Vec::new();
    if cursor.chars.peek() == Some(&'}') {
        return Ok(fields);
    }
    loop {
        let key = cursor.string()?;
        cursor.expect(':')?;
        let value = cursor.value()?;
        if fields.iter().any(|(known, _)| *known == key) {
            return Err(BenchError(format!("repeated JSON key {key}")));
        }
        fields.push((key, value));
        match cursor.chars.next() {
            Some(',') => {}
            Some('}') => break,
            _ => return Err(cursor.bad("object")),
        }
    }
    if cursor.chars.next().is_some() {
        return Err(cursor.bad("trailing text"));
    }
    Ok(fields)
}

/// Typed access to one parsed object.
pub(crate) struct Object(pub(crate) Vec<(String, Json)>);

impl Object {
    pub(crate) fn get(&self, key: &str) -> Result<&Json, BenchError> {
        self.0
            .iter()
            .find(|(known, _)| known == key)
            .map(|(_, value)| value)
            .ok_or_else(|| BenchError(format!("no field {key}")))
    }

    pub(crate) fn string(&self, key: &str) -> Result<&str, BenchError> {
        match self.get(key)? {
            Json::Str(text) => Ok(text),
            _ => Err(BenchError(format!("{key} is not a string"))),
        }
    }

    fn optional_string(&self, key: &str) -> Result<Option<&str>, BenchError> {
        match self.get(key)? {
            Json::Str(text) => Ok(Some(text)),
            Json::Raw(raw) if raw == "null" => Ok(None),
            _ => Err(BenchError(format!("{key} is not a string or null"))),
        }
    }

    pub(crate) fn number(&self, key: &str) -> Result<u64, BenchError> {
        match self.get(key)? {
            Json::Raw(raw) if !raw.starts_with('+') => raw
                .parse()
                .map_err(|_| BenchError(format!("{key} is not a number"))),
            _ => Err(BenchError(format!("{key} is not a number"))),
        }
    }

    pub(crate) fn boolean(&self, key: &str) -> Result<bool, BenchError> {
        match self.get(key)? {
            Json::Raw(raw) if raw == "true" => Ok(true),
            Json::Raw(raw) if raw == "false" => Ok(false),
            _ => Err(BenchError(format!("{key} is not a boolean"))),
        }
    }

    fn list(&self, key: &str) -> Result<&[String], BenchError> {
        match self.get(key)? {
            Json::List(items) => Ok(items),
            _ => Err(BenchError(format!("{key} is not a list"))),
        }
    }
}

fn read(path: &Path) -> Result<String, BenchError> {
    std::fs::read_to_string(path)
        .map_err(|cause| BenchError(format!("{}: {cause}", path.display())))
}

/// One run as the analysis saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    /// Its index in the plan.
    pub index: usize,
    /// Its configuration.
    pub configuration: String,
    /// Its round.
    pub round: u32,
    /// Decision samples after the expansion to `N`.
    pub n: u64,
    /// Missing messages among them (M-11).
    pub missing: u64,
    /// Saturated samples (design 2.3).
    pub saturated: u64,
    /// p50, p99 and p99.9 of the decision samples, ns; `None` when
    /// infinite.
    pub quantiles: [Option<u32>; 3],
    /// The p99.9 of receiver 0's stage from each message's own first
    /// callback (H-5, reported alongside), ns; `None` when infinite.
    pub callback_p999: Option<u32>,
    /// Each receiver's own p99.9 of its receive stage, ns; `None` when
    /// infinite. One entry under F1.
    pub receivers: Vec<Option<u32>>,
    /// Kernel pushbacks of the sender.
    pub backpressure: u64,
    /// R1 messages not acknowledged in time.
    pub ack_timeouts: u64,
    /// Why the run is functional only; empty for an eligible run.
    pub functional_reasons: Vec<String>,
    /// The error that ended the run, if it failed.
    pub error: Option<String>,
}

/// One point as the analysis decided it.
#[derive(Debug, Clone)]
pub struct PointSummary {
    /// The point.
    pub point: Point,
    /// Its runs, in plan order.
    pub runs: Vec<RunSummary>,
    /// With `--interval-on-e4` on an environment that does not decide,
    /// the evaluation as if it did: report only, never graded or counted.
    pub report_only: Option<PointResult>,
    /// The evaluation, when every run succeeded.
    pub result: Option<PointResult>,
    /// The outcome.
    pub outcome: Outcome,
}

/// The analysis of one `measure` directory.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// The host the runs come from.
    pub host: String,
    /// The commit that measured.
    pub commit: String,
    /// The build profile.
    pub profile: String,
    /// The environment class.
    pub environment: Environment,
    /// Its qualification line.
    pub qualification: String,
    /// The plan's fixed options.
    pub options: PlanOptions,
    /// `E_max` as measured: provisional until decision 5.
    pub e_max: EMax,
    /// The F1 eligibility conditions the host failed, as measured.
    pub ineligible: Vec<Ineligible>,
    /// The host record the eligibility and the preflight checks cite.
    pub host_record: Option<String>,
    /// The cores the children were pinned to, or why they were not.
    pub cores: String,
    /// Every planned point, decided or not.
    pub points: Vec<PointSummary>,
    /// Points of the set the harness cannot run yet.
    pub skipped: Vec<(Point, String)>,
    /// The overall result (8.6).
    pub overall: Overall,
    /// The grade of `decision::grade`.
    pub grade: Grade,
    /// Further reasons no decision may rest on this result: functional
    /// reasons of the runs and preflight drift, each named once.
    pub blockers: Vec<String>,
    /// Preflight drift, naming the run and the field.
    pub drift: Vec<String>,
    /// The build that measured: `timing`, or `timing+synthetic`, whose
    /// every run is report-only.
    pub build: String,
    /// Whether report-only intervals were computed on E4.
    pub interval_on_e4: bool,
    /// The total runtime of the runs, ms.
    pub runtime_ms: u64,
    /// The allocation run's `<point>\t<result>` entries, when
    /// `alloc.json` is present (M-9).
    pub allocations: Option<Vec<String>>,
}

impl Analysis {
    /// Whether a decision may rest on this result.
    #[must_use]
    pub fn decision_grade(&self) -> bool {
        self.grade == Grade::Decision && self.blockers.is_empty()
    }

    /// Whether a synthetic build measured: every result is then
    /// report-only, whatever the environment.
    #[must_use]
    pub fn synthetic_build(&self) -> bool {
        self.build.ends_with("+synthetic")
    }
}

/// The blocker of the synthetic test profile, for a synthetic build and
/// for a synthetic configuration (§5.2, ACS 15453).
const SYNTHETIC_BLOCKER: &str = "Synthetic is a test profile, never a candidate (§5.2)";

/// The tag of every verdict a synthetic build prints.
const SYNTHETIC_TAG: &str = "report only (synthetic build); ";

fn parse_rule(text: &str) -> Result<MtuRule, BenchError> {
    match text {
        "CountsEnvelope" => Ok(MtuRule::CountsEnvelope),
        "ExcludesEnvelope" => Ok(MtuRule::ExcludesEnvelope),
        other => Err(BenchError(format!("unknown rule {other}"))),
    }
}

fn parse_class(text: &str) -> Result<Environment, BenchError> {
    match text {
        "E1" => Ok(Environment::E1),
        "E2" => Ok(Environment::E2),
        "E3" => Ok(Environment::E3),
        "E4" => Ok(Environment::E4),
        other => Err(BenchError(format!("unknown environment class {other}"))),
    }
}

/// What one successful run's files hold.
struct RunData {
    /// Exactly `N` decision samples (M-5a, M-5b).
    kept: Vec<u32>,
    /// Saturated decision samples (design 2.3), counted once.
    saturated: u64,
    /// Missing messages in the send file and in each receive file.
    missing: (u64, Vec<u64>),
    /// The p99.9 of receiver 0's H-5 callback stage.
    callback_p999: Option<u32>,
    /// Each receiver's own p99.9 of its receive stage.
    receivers: Vec<Option<u32>>,
}

/// Reads and checks one run's files: every sample header must name the
/// planned point, configuration, stage and round. The decision sample is
/// the per-message sum of the send stage and, under F2, the slowest
/// receiver's receive stage (M-5a, H-3).
fn run_data(dir: &Path, planned: &PlannedRun, n: u64) -> Result<RunData, BenchError> {
    let file = |name: &str, stage: Stage| -> Result<Vec<u32>, BenchError> {
        let path = dir.join(name);
        let read = samples::read_file(&path)
            .map_err(|cause| BenchError(format!("{}: {cause}", path.display())))?;
        let header = &read.header;
        if header.point != planned.point
            || header.profile != planned.configuration
            || header.stage != stage
            || header.run != planned.round
        {
            return Err(BenchError(format!(
                "{}: header {} {} {:?} run {} is not the planned run",
                path.display(),
                header.point,
                header.profile,
                header.stage,
                header.run
            )));
        }
        Ok(read.samples)
    };
    let send = file("send.samples", Stage::Send)?;
    let receives = (0..planned.run.receivers)
        .map(|receiver| {
            file(
                &format!("receive-{receiver}.samples"),
                Stage::Receive { receiver },
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let stages: Vec<&[u32]> = receives.iter().map(Vec::as_slice).collect();
    let (combined, saturated) = samples::combine(&send, &stages)
        .map_err(|cause| BenchError(format!("{}: {cause}", dir.display())))?;
    let sidecar = read(&dir.join("receive-0.rx"))?;
    let callback = sidecar
        .lines()
        .find_map(|line| line.strip_prefix("callback "))
        .ok_or_else(|| BenchError(format!("{}: no callback line", dir.display())))?;
    let callback: Vec<u32> = if callback.is_empty() {
        Vec::new()
    } else {
        callback
            .split(',')
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| BenchError(format!("{}: bad callback sample", dir.display())))
            })
            .collect::<Result<_, _>>()?
    };
    Ok(RunData {
        kept: plan::keep_n(&combined, planned.messages_per_sample, n)?,
        saturated,
        missing: (
            samples::missing(&send),
            receives.iter().map(|r| samples::missing(r)).collect(),
        ),
        callback_p999: stats::p999(&callback).filter(|v| *v != MISSING),
        // Each receiver's own p99.9 on the same expansion to N as the
        // decision sample (it matters for W5).
        receivers: receives
            .iter()
            .map(|r| {
                plan::keep_n(r, planned.messages_per_sample, n)
                    .map(|kept| stats::p999(&kept).filter(|v| *v != MISSING))
            })
            .collect::<Result<_, _>>()?,
    })
}

/// The effective quantile of one receiver that the p99.9 of the
/// per-message maximum over `receivers` independent receivers reads:
/// `q` with `q^k = 0.999` (M-5c; about p99.975 for 4).
#[must_use]
pub fn effective_quantile(receivers: u16) -> f64 {
    0.999_f64.powf(1.0 / f64::from(receivers.max(1)))
}

/// The runs of configuration `name` among one point's runs.
fn config<'a>(
    runs: &'a [(String, Vec<u32>, u64)],
    name: &'a str,
) -> Result<Config<'a>, BenchError> {
    let mine = || {
        runs.iter()
            .filter(move |(configuration, _, _)| configuration == name)
    };
    Ok(Config {
        profile: name,
        runs: mine().map(|(_, kept, _)| kept.as_slice()).collect(),
        saturated: mine()
            .try_fold(0_u64, |total, (_, _, saturated)| {
                total.checked_add(*saturated)
            })
            .ok_or_else(|| BenchError("saturation count overflow".into()))?,
    })
}

/// Analyzes the `measure` directory `out`.
///
/// # Errors
///
/// Another manifest, a malformed or inconsistent file, or results that
/// are not the plan's.
pub fn analyze(out: &Path) -> Result<Analysis, BenchError> {
    analyze_with(out, false)
}

/// [`analyze`], and with `interval_on_e4` an interval for every point of
/// an environment that does not decide, labelled "report only, E4": it
/// never reaches `grade()` or the overall result (ACS 15356).
///
/// # Errors
///
/// As [`analyze`].
pub fn analyze_with(out: &Path, interval_on_e4: bool) -> Result<Analysis, BenchError> {
    let header = Object(parse_object(&read(&out.join("measure.json"))?)?);
    let (version, hash) = (
        header.string("manifest_version")?,
        header.string("manifest_sha256")?,
    );
    if version != VERSION || hash != MANIFEST_SHA256 {
        return Err(BenchError(format!(
            "measured under manifest {version} ({hash}); this analysis is for {VERSION} ({MANIFEST_SHA256})"
        )));
    }
    let build = header.string("build")?.to_string();
    if build != "timing" && build != "timing+synthetic" {
        return Err(BenchError(format!(
            "measured by the {build} build: only a timing build's runs are analyzed (M-9)"
        )));
    }
    if header.string("faults")? != "off" {
        return Err(BenchError(
            "the runs were not measured with faults off".into(),
        ));
    }
    let options = PlanOptions {
        runs: u32::try_from(header.number("rounds")?).map_err(|_| BenchError("rounds".into()))?,
        messages: header.number("messages")?,
        warmup: header.number("warmup")?,
        e_max: u32::try_from(header.number("e_max")?).map_err(|_| BenchError("e_max".into()))?,
        rule: parse_rule(header.string("rule")?)?,
        configurations: header.list("configurations")?.to_vec(),
        f2: match header.get("f2")? {
            Json::Raw(raw) if raw == "true" => true,
            Json::Raw(raw) if raw == "false" => false,
            _ => return Err(BenchError("f2 is not a boolean".into())),
        },
    };
    let plan: Plan = plan::expand(&primary(), &options)?;
    let (a, b) = match options.configurations.as_slice() {
        [first, a, b] if first == BASELINE => (a.clone(), b.clone()),
        _ => {
            return Err(BenchError(format!(
                "the analysis needs {BASELINE}, a and b; the plan has {:?}",
                options.configurations
            )));
        }
    };
    let environment = parse_class(header.string("class")?)?;
    let e_max = if header.string("e_max_status")? == "decided" {
        EMax::Decided(options.e_max)
    } else {
        EMax::Provisional(options.e_max)
    };
    let ineligible: Vec<Ineligible> = header
        .list("ineligible")?
        .iter()
        .map(|reason| Ineligible::decode(reason).map_err(BenchError))
        .collect::<Result<_, _>>()?;
    let eligible = match header.get("eligible")? {
        Json::Raw(raw) if raw == "true" => true,
        Json::Raw(raw) if raw == "false" => false,
        _ => return Err(BenchError("eligible is not a boolean".into())),
    };
    if eligible != ineligible.is_empty() {
        return Err(BenchError(
            "measure.json: eligible contradicts its reasons".into(),
        ));
    }
    let host_record = header
        .optional_string("host_record")?
        .map(ToString::to_string);
    let mut blockers: Vec<String> = Vec::new();
    if build.ends_with("+synthetic") {
        blockers.push(format!(
            "{SYNTHETIC_BLOCKER}: a {build} build, whose every run is report-only, its trusted runs included (ACS 15453)"
        ));
    }
    for configuration in &options.configurations {
        if crate::wire::profile::is_synthetic(configuration) {
            blockers.push(format!("{SYNTHETIC_BLOCKER}: {configuration}"));
        }
    }
    // The record's preflight fields, which every run must match (4.2
    // condition 4).
    let record_fields = match &host_record {
        None => None,
        Some(_) => {
            let text = read(&out.join("host-record.md"))?;
            let fields = preflight::from_record(&text).map(ToString::to_string);
            if fields.is_none() {
                blockers.push("the host record has no preflight fields (4.3)".to_string());
            }
            fields
        }
    };
    let lines: Vec<Object> = read(&out.join("results.jsonl"))?
        .lines()
        .map(|line| parse_object(line).map(Object))
        .collect::<Result<_, _>>()?;
    if lines.len() != plan.runs.len() {
        return Err(BenchError(format!(
            "{} results for {} planned runs",
            lines.len(),
            plan.runs.len()
        )));
    }
    let start = read(&out.join("preflight-start.txt"))?;
    let mut previous = start.clone();
    let mut drift = Vec::new();
    let mut runtime_ms = 0_u64;
    let mut points: Vec<PointSummary> = Vec::new();
    let spec = BootstrapSpec::manifest(DECISION_METHOD, SEED);
    let mut point_runs: Vec<(String, Vec<u32>, u64)> = Vec::new();
    for (index, (planned, line)) in plan.runs.iter().zip(&lines).enumerate() {
        let expected = (
            u64::try_from(index).map_err(|_| BenchError("index".into()))?,
            planned.point.to_string(),
            planned.configuration.as_str(),
            u64::from(planned.round),
        );
        let found = (
            line.number("index")?,
            line.string("point")?.to_string(),
            line.string("configuration")?,
            line.number("round")?,
        );
        if expected != found {
            return Err(BenchError(format!(
                "result {index} is {found:?}, the plan has {expected:?}"
            )));
        }
        runtime_ms = runtime_ms
            .checked_add(line.number("duration_ms")?)
            .ok_or_else(|| BenchError("runtime overflow".into()))?;
        if line.string("build")? != build {
            return Err(BenchError(format!(
                "result {index} comes from the {} build, not the {build} build of measure.json",
                line.string("build")?
            )));
        }
        let planned_dir = format!("runs/{index:04}_{}", planned.slug());
        if line.string("dir")? != planned_dir {
            return Err(BenchError(format!(
                "result {index} names {}, the plan has {planned_dir}",
                line.string("dir")?
            )));
        }
        for (field, value) in [
            ("sequences", planned.run.messages),
            ("messages_per_sample", planned.messages_per_sample),
            ("surplus", planned.surplus),
            ("warmup", planned.run.warmup),
        ] {
            if line.number(field)? != value {
                return Err(BenchError(format!(
                    "result {index}: {field} {}, the plan has {value}",
                    line.number(field)?
                )));
            }
        }
        let dir = out.join(&planned_dir);
        let label = format!(
            "run {index} ({} {} round {})",
            planned.point, planned.configuration, planned.round
        );
        let snapshot = read(&dir.join("preflight.txt"))?;
        let record_base = record_fields.clone().unwrap_or_default();
        let mut bases = vec![
            ("the first snapshot", &start),
            ("the previous run", &previous),
        ];
        if record_fields.is_some() {
            bases.push(("the host record", &record_base));
        }
        for (against, base) in bases {
            for field in preflight::drift(base, &snapshot)? {
                let entry = format!("{label} against {against}: {field}");
                if !drift.contains(&entry) {
                    drift.push(entry);
                }
            }
        }
        previous = snapshot;
        let error = line.optional_string("error")?.map(ToString::to_string);
        let mut summary = RunSummary {
            index,
            configuration: planned.configuration.clone(),
            round: planned.round,
            n: 0,
            missing: 0,
            saturated: 0,
            quantiles: [None; 3],
            callback_p999: None,
            receivers: Vec::new(),
            backpressure: 0,
            ack_timeouts: 0,
            functional_reasons: Vec::new(),
            error: error.clone(),
        };
        if error.is_none() {
            summary.backpressure = line.number("backpressure")?;
            summary.ack_timeouts = line.number("ack_timeouts")?;
            summary.functional_reasons = line.list("functional_reasons")?.to_vec();
            let functional_only = match line.get("functional_only")? {
                Json::Raw(raw) if raw == "true" => true,
                Json::Raw(raw) if raw == "false" => false,
                _ => return Err(BenchError(format!("result {index}: functional_only"))),
            };
            if functional_only == summary.functional_reasons.is_empty() {
                return Err(BenchError(format!(
                    "result {index}: functional_only contradicts its reasons"
                )));
            }
            for reason in &summary.functional_reasons {
                if !blockers.contains(reason) {
                    blockers.push(reason.clone());
                }
            }
            let data = run_data(&dir, planned, options.messages)?;
            let receive_missing = line
                .list("receive_missing")?
                .iter()
                .map(|count| {
                    count
                        .parse::<u64>()
                        .map_err(|_| BenchError(format!("result {index}: receive_missing")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if (line.number("send_missing")?, receive_missing) != data.missing {
                return Err(BenchError(format!(
                    "result {index}: missing counts differ from the sample files {:?}",
                    data.missing
                )));
            }
            let (kept, saturated) = (data.kept, data.saturated);
            summary.callback_p999 = data.callback_p999;
            summary.receivers = data.receivers;
            let finite = |value: Option<u32>| value.filter(|v| *v != MISSING);
            summary.n = u64::try_from(kept.len()).map_err(|_| BenchError("n".into()))?;
            summary.missing = samples::missing(&kept);
            summary.saturated = saturated;
            summary.quantiles = [
                finite(stats::quantile(&kept, 1, 2)),
                finite(stats::quantile(&kept, 99, 100)),
                finite(stats::p999(&kept)),
            ];
            point_runs.push((planned.configuration.clone(), kept, saturated));
        }
        let last = plan
            .runs
            .get(index.checked_add(1).unwrap_or(index))
            .is_none_or(|next| next.point != planned.point);
        match points.last_mut() {
            Some(current) if current.point == planned.point => current.runs.push(summary),
            _ => points.push(PointSummary {
                point: planned.point,
                runs: vec![summary],
                result: None,
                outcome: Outcome::NotDemonstrated(Cause::NotMeasured),
                report_only: None,
            }),
        }
        if last {
            let current = points
                .last_mut()
                .ok_or_else(|| BenchError("point".into()))?;
            let failed: Vec<String> = current
                .runs
                .iter()
                .filter_map(|run| {
                    run.error
                        .as_ref()
                        .map(|e| format!("run {}: {e}", run.index))
                })
                .collect();
            if failed.is_empty() {
                let result = decision::evaluate_point(&PointInput {
                    point: planned.point,
                    environment,
                    a: config(&point_runs, &a)?,
                    b: config(&point_runs, &b)?,
                    trusted: config(&point_runs, BASELINE)?,
                    attempt: Attempt::First,
                    spec,
                })
                .map_err(|cause| BenchError(format!("{}: {cause}", planned.point)))?;
                current.outcome = result.outcome.clone();
                current.result = Some(result);
                if interval_on_e4 && !environment.decides() {
                    // Report only: the same evaluation as if E1, for its
                    // interval; never graded or counted (ACS 15356).
                    current.report_only = Some(
                        decision::evaluate_point(&PointInput {
                            point: planned.point,
                            environment: Environment::E1,
                            a: config(&point_runs, &a)?,
                            b: config(&point_runs, &b)?,
                            trusted: config(&point_runs, BASELINE)?,
                            attempt: Attempt::First,
                            spec,
                        })
                        .map_err(|cause| BenchError(format!("{}: {cause}", planned.point)))?,
                    );
                }
            } else {
                current.outcome = Outcome::NotDemonstrated(Cause::Other(format!(
                    "{} failed runs: {}",
                    failed.len(),
                    failed.join("; ")
                )));
            }
            point_runs.clear();
        }
    }
    blockers.extend(
        drift
            .iter()
            .map(|entry| format!("preflight drift: {entry}")),
    );
    // The allocation run, from its own build (M-9): only an absent file
    // means not measured; it must cover exactly the measured points, from
    // the commit that measured.
    let allocations = match std::fs::read_to_string(out.join("alloc.json")) {
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => None,
        Err(cause) => return Err(BenchError(format!("alloc.json: {cause}"))),
        Ok(text) => {
            let alloc = Object(parse_object(&text)?);
            if !alloc.string("build")?.starts_with("alloc-count")
                || alloc.string("manifest_sha256")? != MANIFEST_SHA256
            {
                return Err(BenchError(
                    "alloc.json is not an allocation build's under this manifest".into(),
                ));
            }
            if alloc.string("commit")? != header.string("commit")? {
                return Err(BenchError(format!(
                    "alloc.json comes from commit {}, the runs from {}",
                    alloc.string("commit")?,
                    header.string("commit")?
                )));
            }
            let entries = alloc.list("points")?.to_vec();
            let mut covered: Vec<String> = entries
                .iter()
                .map(|entry| {
                    entry
                        .split_once('\t')
                        .map_or(entry.as_str(), |(point, _)| point)
                        .to_string()
                })
                .collect();
            let mut measured: Vec<String> = points.iter().map(|p| p.point.to_string()).collect();
            covered.sort_unstable();
            measured.sort_unstable();
            if covered != measured {
                return Err(BenchError(format!(
                    "alloc.json covers {covered:?}, the runs measured {measured:?}"
                )));
            }
            Some(entries)
        }
    };
    let outcomes: Vec<(Point, Outcome)> = points
        .iter()
        .map(|point| (point.point, point.outcome.clone()))
        .collect();
    let overall = decision::overall(&outcomes, DecisionSet::default());
    let results: Vec<PointResult> = points.iter().filter_map(|p| p.result.clone()).collect();
    let grade = decision::grade(&GradeInputs {
        e_max,
        ineligible: &ineligible,
        min_warmup: options.warmup,
        results: &results,
        overall: &overall,
    });
    Ok(Analysis {
        host: header.string("host")?.to_string(),
        commit: header.string("commit")?.to_string(),
        profile: header.string("profile")?.to_string(),
        environment,
        qualification: header.string("environment")?.to_string(),
        cores: match header.get("cores")? {
            Json::List(cores) => format!("rx core {}", cores.join(", tx core ")),
            _ => format!(
                "unpinned: {}",
                header.string("unpinned").unwrap_or("unknown")
            ),
        },
        options,
        e_max,
        ineligible,
        host_record,
        points,
        skipped: plan.skipped,
        overall,
        grade,
        blockers,
        drift,
        runtime_ms,
        build,
        interval_on_e4,
        allocations,
    })
}

fn ns(value: Option<u32>) -> String {
    value.map_or_else(|| "∞".to_string(), |v| v.to_string())
}

fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Win(Side::A) => "a wins".to_string(),
        Outcome::Win(Side::B) => "b wins".to_string(),
        Outcome::Tie => "tie".to_string(),
        Outcome::NotDemonstrated(cause) => format!("Not demonstrated: {cause}"),
    }
}

/// `report.md`.
#[must_use]
pub fn report(analysis: &Analysis) -> String {
    let options = &analysis.options;
    let mut out = String::new();
    let _ = writeln!(out, "# Wire measurement report\n");
    let headline = if analysis.decision_grade() {
        "decision grade".to_string()
    } else {
        "not decision grade".to_string()
    };
    let _ = writeln!(out, "**Grade:** {headline}.\n");
    let _ = writeln!(
        out,
        "- Manifest {VERSION}, SHA-256 `{MANIFEST_SHA256}` (note \
         `karyos/threat-model-manifest-v2-hash`)."
    );
    let _ = writeln!(
        out,
        "- Host `{}`, commit `{}`, cargo profile `{}`, environment {} ({}).",
        analysis.host,
        analysis.commit,
        analysis.profile,
        analysis.environment,
        analysis.qualification
    );
    let _ = writeln!(out, "- Cores: {}. Faults: off.", analysis.cores);
    let _ = writeln!(
        out,
        "- E_max {}, rule {:?}; N {} after a warmup of {}; {} rounds of {}.",
        analysis.e_max,
        options.rule,
        options.messages,
        options.warmup,
        options.runs,
        options.configurations.join(", ")
    );
    if !options.sufficient() {
        let _ = writeln!(out, "- Label: **{INSUFFICIENT}**.");
    }
    let _ = writeln!(
        out,
        "- Method: {DECISION_METHOD} (manifest 2.0 §8.3): a 95% Welch t interval on \
         per-run p99.9 values, Welch-Satterthwaite degrees of freedom rounded \
         down; {}.",
        seed_text()
    );
    let _ = writeln!(out, "- Build: {}.", analysis.build);
    for configuration in &options.configurations {
        let spin = configuration
            .strip_prefix(crate::wire::profile::SYNTHETIC)
            .and_then(|spin| spin.parse::<u64>().ok());
        if let Some(spin) = spin {
            let _ = writeln!(
                out,
                "- Expected, a stated expectation and not a check: {configuration} adds about \
                 2 × {spin} = {} ns to the decision sample, since it spins {spin} ns in seal \
                 and in open and the sample sums both stages.",
                spin.checked_mul(2).unwrap_or(spin)
            );
        }
    }
    let _ = writeln!(out, "- Measured runtime: {} ms.\n", analysis.runtime_ms);
    let _ = writeln!(out, "## Eligibility (4.2)\n");
    let _ = writeln!(
        out,
        "- Host record cited: {}.",
        analysis
            .host_record
            .as_deref()
            .map_or_else(|| "none".to_string(), |path| format!("`{path}`"))
    );
    if analysis.ineligible.is_empty() {
        let _ = writeln!(out, "- F1: eligible.");
    } else {
        let _ = writeln!(out, "- F1: ineligible:");
        for reason in &analysis.ineligible {
            let _ = writeln!(out, "  - {reason}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Points\n");
    for point in &analysis.points {
        let _ = writeln!(
            out,
            "### {}: {}{}{}\n",
            point.point,
            if analysis.synthetic_build() {
                SYNTHETIC_TAG
            } else {
                ""
            },
            if matches!(point.point.fanout, Fanout::F2 { .. }) {
                "reported only (M-6); "
            } else {
                ""
            },
            outcome_text(&point.outcome)
        );
        if let Fanout::F2 { receivers } = point.point.fanout {
            let _ = writeln!(
                out,
                "- partial: no SM/NAK (P2.7); reported only (M-6). Reading: slowest \
                 receiver, the per-message maximum of the receive stage over {receivers} \
                 receivers (H-3), effective quantile p{:.3} of one receiver (M-5c).",
                effective_quantile(u16::from(receivers)) * 100.0
            );
            for run in &point.runs {
                let own: Vec<String> = run.receivers.iter().map(|v| ns(*v)).collect();
                let _ = writeln!(
                    out,
                    "- run {} receivers' own p99.9: [{}] ns",
                    run.index,
                    own.join(", ")
                );
            }
        }
        if let Some(result) = &point.result {
            for (name, per_run, cv) in &result.spread {
                let per_run: Vec<String> = per_run
                    .iter()
                    .map(|v| ns(Some(*v).filter(|v| *v != MISSING)))
                    .collect();
                let _ = writeln!(
                    out,
                    "- {name}: run p99.9 [{}] ns, CV {}",
                    per_run.join(", "),
                    cv.map_or_else(|| "n/a".to_string(), |cv| format!("{:.1}%", cv * 100.0))
                );
            }
            if let Some(bootstrap) = &result.bootstrap {
                let pooled: Vec<String> = bootstrap
                    .pooled_p999
                    .iter()
                    .map(|v| ns(Some(*v).filter(|v| *v != MISSING)))
                    .collect();
                let _ = writeln!(
                    out,
                    "- pooled p99.9 of a, b and trusted (reported, never deciding): [{}] ns",
                    pooled.join(", ")
                );
                let interval = |estimate: &stats::Estimate| match estimate.interval.ends {
                    Some((low, high)) => format!("{} [{low}, {high}]", estimate.point),
                    None => format!("{} (no interval)", estimate.point),
                };
                let _ = writeln!(out, "- added a: {} ns", interval(&bootstrap.added_a));
                let _ = writeln!(out, "- added b: {} ns", interval(&bootstrap.added_b));
                let _ = writeln!(
                    out,
                    "- difference a - b: {} ns",
                    interval(&bootstrap.difference)
                );
            }
        }
        if let Some(report_only) = &point.report_only {
            let interval = |estimate: &stats::Estimate| match estimate.interval.ends {
                Some((low, high)) => format!("{} [{low}, {high}]", estimate.point),
                None => format!("{} (no interval)", estimate.point),
            };
            let estimates = report_only.bootstrap.as_ref().map_or_else(
                || "no interval".to_string(),
                |bootstrap| {
                    format!(
                        "added a {} ns, added b {} ns, difference a - b {} ns",
                        interval(&bootstrap.added_a),
                        interval(&bootstrap.added_b),
                        interval(&bootstrap.difference)
                    )
                },
            );
            let _ = writeln!(
                out,
                "- **report only, E4** (`--interval-on-e4`; never graded or counted): {estimates}; it would read: {}",
                outcome_text(&report_only.outcome)
            );
        }
        let shown = |d: Option<i128>| d.map_or_else(|| "n/a".to_string(), |d| d.to_string());
        let [p50_a, p50_b, p50_ab] = p50_differences(point, &options.configurations);
        let _ = writeln!(
            out,
            "- p50, report only, not the manifest statistic (E4 sanity): a - trusted {} ns, b - trusted {} ns, a - b {} ns",
            shown(p50_a),
            shown(p50_b),
            shown(p50_ab)
        );
        let _ = writeln!(
            out,
            "\n| run | configuration | round | n | missing | saturated | p50 | p99 | p99.9 | H-5 callback p99.9 (receiver 0) | backpressure | ack timeouts | error |"
        );
        let _ = writeln!(
            out,
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
        );
        for run in &point.runs {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                run.index,
                run.configuration,
                run.round,
                run.n,
                run.missing,
                run.saturated,
                ns(run.quantiles[0]),
                ns(run.quantiles[1]),
                ns(run.quantiles[2]),
                ns(run.callback_p999),
                run.backpressure,
                run.ack_timeouts,
                run.error.as_deref().unwrap_or("").replace('|', "\\|")
            );
        }
        let _ = writeln!(out);
    }
    for (point, reason) in &analysis.skipped {
        let _ = writeln!(out, "- {point}: skipped, {reason}");
    }
    let overall = &analysis.overall;
    let verdict = match overall.verdict {
        Verdict::Wins(Side::A) => "a wins",
        Verdict::Wins(Side::B) => "b wins",
        Verdict::Tie => "tie",
    };
    let _ = writeln!(out, "\n## Overall (8.6)\n");
    let _ = writeln!(
        out,
        "{}{verdict}, {}: {} won by a, {} by b, {} ties.",
        if analysis.synthetic_build() {
            SYNTHETIC_TAG
        } else {
            ""
        },
        overall.label(),
        overall.wins_a.len(),
        overall.wins_b.len(),
        overall.ties.len()
    );
    for (point, cause) in &overall.missing {
        let _ = writeln!(out, "- {point}: {cause}");
    }
    for point in &overall.reported_only {
        let _ = writeln!(
            out,
            "- {point}: reported only (M-6, F2 before P2.7), outside the decision set"
        );
    }
    let _ = writeln!(out, "\n## Tie breakers (8.7)\n");
    // Both sides of an A/A run are the trusted profile: the same
    // simplicity and the same envelope.
    let same = TieBreakInput {
        simplicity: decision::Simplicity {
            dependency_families: 0,
            crates: 0,
            primitive_families: 0,
        },
        envelope: 0,
    };
    let decided = match decision::break_tie(&same, &same) {
        TieBreak::Simplicity(side) => format!("(a) simplicity: {side:?}"),
        TieBreak::MtuOverhead(side) => format!("(b) MTU overhead: {side:?}"),
        TieBreak::OwnerDecides => {
            "(c) the owner decides: a and b are the same profile, equally simple, with the same envelope"
                .to_string()
        }
    };
    let _ = writeln!(
        out,
        "Applied only to an overall tie: (a) simplicity, (b) MTU overhead at 1408, (c) the owner. Here: {decided}."
    );
    let _ = writeln!(out, "\n## Grade\n");
    match &analysis.grade {
        Grade::Decision => {
            let _ = writeln!(out, "- `decision::grade`: decision.");
        }
        Grade::NotDecisionGrade(reasons) => {
            for reason in reasons {
                let _ = writeln!(out, "- {reason}");
            }
        }
    }
    for blocker in &analysis.blockers {
        let _ = writeln!(out, "- {blocker}");
    }
    let _ = writeln!(out, "\n## Allocations (M-9)\n");
    match &analysis.allocations {
        None => {
            let _ = writeln!(
                out,
                "Not measured: no alloc.json (the allocation build did not run)."
            );
        }
        Some(points) => {
            let zero = points.iter().all(|entry| {
                entry
                    .split_once('\t')
                    .and_then(|(_, result)| result.strip_prefix("send=0 receive="))
                    .is_some_and(|receive| receive.split(',').all(|n| n == "0"))
            });
            let _ = writeln!(
                out,
                "From the allocation build (feature alloc-count, never timed): {}.",
                if zero {
                    "zero allocations on both stages at every point"
                } else {
                    "a stage allocates or a run failed; see below"
                }
            );
            for entry in points {
                let _ = writeln!(out, "- {}", entry.replace('\t', ": "));
            }
        }
    }
    let _ = writeln!(out, "\n## Gates (manifest 7)\n");
    for (gate, status) in decision::GateTable::default().rows() {
        let _ = writeln!(out, "- {}: {status:?}", gate.name());
    }
    let _ = writeln!(out, "\n{}", decision::AARCH64_ROW);
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A contrast as a JSON value: a number when finite, else `"+inf"`,
/// `"-inf"` or `"undefined"`.
fn json_value(value: stats::Value) -> String {
    match value {
        stats::Value::Finite(ns) => ns.to_string(),
        stats::Value::PosInf => "\"+inf\"".to_string(),
        stats::Value::NegInf => "\"-inf\"".to_string(),
        stats::Value::Undefined => "\"undefined\"".to_string(),
    }
}

fn json_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|item| json_string(item))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// The mean of the per-run p50 of each configuration of `point`, in
/// configuration order: report only, not the manifest statistic (an E4
/// sanity check, ACS 15467); `None` for a configuration with an infinite
/// or missing p50.
fn mean_p50(point: &PointSummary, configurations: &[String]) -> Vec<Option<u64>> {
    configurations
        .iter()
        .map(|configuration| {
            let values: Vec<u64> = point
                .runs
                .iter()
                .filter(|run| &run.configuration == configuration)
                .map(|run| run.quantiles[0].map(u64::from))
                .collect::<Option<_>>()?;
            let count = u64::try_from(values.len()).ok().filter(|n| *n > 0)?;
            values
                .iter()
                .try_fold(0_u64, |total, v| total.checked_add(*v))?
                .checked_div(count)
        })
        .collect()
}

/// `x - y` of two means, signed.
fn difference(x: Option<u64>, y: Option<u64>) -> Option<i128> {
    Some(i128::from(x?) - i128::from(y?))
}

/// The p50 differences a - trusted, b - trusted and a - b of `point`.
fn p50_differences(point: &PointSummary, configurations: &[String]) -> [Option<i128>; 3] {
    let means = mean_p50(point, configurations);
    let (trusted, a, b) = (
        means.first().copied().flatten(),
        means.get(1).copied().flatten(),
        means.get(2).copied().flatten(),
    );
    [
        difference(a, trusted),
        difference(b, trusted),
        difference(a, b),
    ]
}

/// The added latencies and their difference of `result`, as JSON.
fn estimates_json(result: Option<&PointResult>) -> String {
    result
        .and_then(|result| result.bootstrap.as_ref())
        .map_or_else(
            || "null".to_string(),
            |bootstrap| {
                let estimate = |e: &stats::Estimate| {
                    format!(
                        "{{\"point\":{},\"interval\":{}}}",
                        json_value(e.point),
                        e.interval.ends.map_or_else(
                            || "null".to_string(),
                            |(low, high)| format!("[{},{}]", json_value(low), json_value(high))
                        )
                    )
                };
                format!(
                    "{{\"added_a\":{},\"added_b\":{},\"difference\":{}}}",
                    estimate(&bootstrap.added_a),
                    estimate(&bootstrap.added_b),
                    estimate(&bootstrap.difference)
                )
            },
        )
}

/// `analysis.json`: one object, machine readable.
#[must_use]
pub fn json(analysis: &Analysis) -> String {
    let points: Vec<String> = analysis
        .points
        .iter()
        .map(|point| {
            let estimates = estimates_json(point.result.as_ref());
            let report_only = point.report_only.as_ref().map_or_else(
                || "null".to_string(),
                |result| {
                    format!(
                        "{{\"label\":\"report only, E4\",\"outcome\":{},\"estimates\":{}}}",
                        json_string(&outcome_text(&result.outcome)),
                        estimates_json(Some(result))
                    )
                },
            );
            let cvs = point.result.as_ref().map_or_else(
                || "null".to_string(),
                |result| {
                    let cvs: Vec<String> = result
                        .spread
                        .iter()
                        .map(|(name, _, cv)| {
                            format!(
                                "{}:{}",
                                json_string(name),
                                cv.map_or_else(|| "null".to_string(), |cv| format!("{cv:.6}"))
                            )
                        })
                        .collect();
                    format!("{{{}}}", cvs.join(","))
                },
            );
            let runs: Vec<String> = point
                .runs
                .iter()
                .map(|run| {
                    let number = |v: Option<u32>| v.map_or_else(|| "null".to_string(), |v| v.to_string());
                    format!(
                        "{{\"index\":{},\"configuration\":{},\"round\":{},\"n\":{},\"missing\":{},\"saturated\":{},\"p50\":{},\"p99\":{},\"p999\":{},\"callback_p999\":{},\"error\":{}}}",
                        run.index,
                        json_string(&run.configuration),
                        run.round,
                        run.n,
                        run.missing,
                        run.saturated,
                        number(run.quantiles[0]),
                        number(run.quantiles[1]),
                        number(run.quantiles[2]),
                        number(run.callback_p999),
                        run.error.as_deref().map_or_else(|| "null".to_string(), json_string)
                    )
                })
                .collect();
            let number = |d: Option<i128>| d.map_or_else(|| "null".to_string(), |d| d.to_string());
            let [p50_a, p50_b, p50_ab] = p50_differences(point, &analysis.options.configurations);
            let p50 = format!(
                "{{\"label\":\"report only, not the manifest statistic (E4 sanity)\",\"a_minus_trusted\":{},\"b_minus_trusted\":{},\"a_minus_b\":{}}}",
                number(p50_a),
                number(p50_b),
                number(p50_ab)
            );
            format!(
                "{{\"point\":{},\"outcome\":{},\"cv\":{cvs},\"runs\":[{}],\"estimates\":{estimates},\"report_only\":{report_only},\"p50\":{p50}}}",
                json_string(&point.point.to_string()),
                json_string(&outcome_text(&point.outcome)),
                runs.join(",")
            )
        })
        .collect();
    let grade = match &analysis.grade {
        Grade::Decision => Vec::new(),
        Grade::NotDecisionGrade(reasons) => reasons.iter().map(ToString::to_string).collect(),
    };
    let fields = [
        format!("\"manifest_version\":{}", json_string(VERSION)),
        format!("\"manifest_sha256\":{}", json_string(MANIFEST_SHA256)),
        format!("\"host\":{}", json_string(&analysis.host)),
        format!("\"commit\":{}", json_string(&analysis.commit)),
        format!(
            "\"class\":{}",
            json_string(&analysis.environment.to_string())
        ),
        format!(
            "\"method\":{{\"name\":{},\"level\":0.95,\"df\":\"Welch-Satterthwaite, rounded down\",\"seed\":{},\"seed_note\":{}}}",
            json_string(&DECISION_METHOD.to_string()),
            recorded_seed().map_or_else(|| "null".to_string(), |seed| seed.to_string()),
            json_string(&seed_text())
        ),
        format!("\"messages\":{}", analysis.options.messages),
        format!("\"build\":{}", json_string(&analysis.build)),
        format!(
            "\"allocations\":{}",
            analysis
                .allocations
                .as_ref()
                .map_or_else(|| "null".to_string(), |entries| json_list(entries))
        ),
        format!("\"interval_on_e4\":{}", analysis.interval_on_e4),
        format!("\"rounds\":{}", analysis.options.runs),
        format!("\"decision_grade\":{}", analysis.decision_grade()),
        format!("\"grade_reasons\":{}", json_list(&grade)),
        format!("\"blockers\":{}", json_list(&analysis.blockers)),
        format!("\"drift\":{}", json_list(&analysis.drift)),
        format!("\"eligible\":{}", analysis.ineligible.is_empty()),
        format!(
            "\"ineligible\":{}",
            json_list(
                &analysis
                    .ineligible
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            )
        ),
        format!(
            "\"host_record\":{}",
            analysis
                .host_record
                .as_deref()
                .map_or_else(|| "null".to_string(), json_string)
        ),
        format!("\"overall\":{}", json_string(analysis.overall.label())),
        format!("\"points\":[{}]", points.join(",")),
    ];
    format!("{{{}}}\n", fields.join(","))
}

/// Analyzes `out` and writes `report.md` and `analysis.json` into it.
///
/// # Errors
///
/// The errors of [`analyze`], or a file that cannot be written.
pub fn write(out: &Path) -> Result<Analysis, BenchError> {
    write_with(out, false)
}

/// [`write()`] with [`analyze_with`]'s `interval_on_e4`.
///
/// # Errors
///
/// As [`write()`].
pub fn write_with(out: &Path, interval_on_e4: bool) -> Result<Analysis, BenchError> {
    let analysis = analyze_with(out, interval_on_e4)?;
    for (name, text) in [
        ("report.md", report(&analysis)),
        ("analysis.json", json(&analysis)),
    ] {
        std::fs::write(out.join(name), text)
            .map_err(|cause| BenchError(format!("{name}: {cause}")))?;
    }
    Ok(analysis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_json_reader_reads_what_measure_writes() {
        let fields =
            parse_object(r#"{"a":"x\"y\\z\n","b":12,"c":null,"d":["p","q\"r"],"e":[],"f":true}"#)
                .unwrap();
        let object = Object(fields);
        assert_eq!(object.string("a").unwrap(), "x\"y\\z\n");
        assert_eq!(object.number("b").unwrap(), 12);
        assert_eq!(object.optional_string("c").unwrap(), None);
        assert_eq!(object.list("d").unwrap(), ["p", "q\"r"]);
        assert!(object.list("e").unwrap().is_empty());
        assert!(object.number("a").is_err());
        assert!(parse_object(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_object(r#"{"a":1} x"#).is_err());
        assert!(parse_object(r#"{"a":"open}"#).is_err());
    }

    #[test]
    fn the_json_reader_refuses_what_json_does_not_allow() {
        assert!(parse_object(r#"{"a":"\q"}"#).is_err());
        assert!(parse_object(r#"{"a":"\u12"}"#).is_err());
        assert!(parse_object(r#"{"a":"\u12zz"}"#).is_err());
        assert_eq!(
            Object(parse_object(r#"{"a":"\tA\/"}"#).unwrap())
                .string("a")
                .unwrap(),
            "\tA/"
        );
    }

    use std::time::Duration;

    use crate::manifest::{ILLUSTRATIVE_E_MAX, Shape};
    use crate::measure::result_line;
    use crate::samples::{Header, RunSamples};
    use crate::wire::stage::{ReceiverSamples, StageSamples};

    /// The `measure.json` fields of an eligible host without a record,
    /// E_max provisional.
    const ELIGIBLE: &str = "\"e_max_status\":\"provisional E_max (illustrative, manifest 6.1)\",\
                            \"eligible\":true,\"ineligible\":[],\"host_record\":null";

    /// One run as the fixture is about to write it: its plan entry, its
    /// outcome and its preflight snapshot.
    type Edit = dyn Fn(&PlannedRun, usize, &mut Result<StageSamples, BenchError>, &mut String);

    /// A measured directory of the smoke plan with `N` = 10, class
    /// `class`, `facts` as the eligibility fields of `measure.json`, an
    /// optional cited host record, every run passed through `edit` before
    /// it is written. Run `i`'s samples are `1000 + 10 * (i % 5) + j`, so
    /// the CV gate accepts every configuration.
    fn fixture(
        name: &str,
        class: &str,
        hash: &str,
        facts: &str,
        record: Option<&str>,
        edit: &Edit,
    ) -> std::path::PathBuf {
        fixture_with(name, class, hash, facts, record, |_| {}, edit)
    }

    /// [`fixture`] with F2 on or off. Under F2, receiver `i` of a run is
    /// `10 * i` ns slower than receiver 0, so the slowest is the last.
    fn fixture_with(
        name: &str,
        class: &str,
        hash: &str,
        facts: &str,
        record: Option<&str>,
        tune: fn(&mut PlanOptions),
        edit: &Edit,
    ) -> std::path::PathBuf {
        let out =
            std::env::temp_dir().join(format!("karyos-analyze-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let mut options = PlanOptions::smoke(ILLUSTRATIVE_E_MAX, MtuRule::CountsEnvelope);
        options.messages = 10;
        options.warmup = 0;
        options.f2 = false;
        tune(&mut options);
        let f2 = options.f2;
        let plan = plan::expand(&primary(), &options).unwrap();
        let configurations: Vec<String> = options
            .configurations
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect();
        std::fs::create_dir_all(out.join("runs")).unwrap();
        let facts = match record {
            Some(text) => {
                std::fs::write(out.join("host-record.md"), text).unwrap();
                facts.replace("\"host_record\":null", "\"host_record\":\"/records/h.md\"")
            }
            None => facts.to_string(),
        };
        std::fs::write(
            out.join("measure.json"),
            format!(
                "{{\"manifest_version\":\"{VERSION}\",\"manifest_sha256\":\"{hash}\",\
                 \"faults\":\"off\",\"build\":\"timing\",\"host\":\"h\",\"profile\":\"release\",\
                 \"commit\":\"c\",\"class\":\"{class}\",\"environment\":\"{class}\",\
                 \"messages\":10,\"warmup\":0,\"rounds\":5,\"e_max\":64,\
                 \"rule\":\"CountsEnvelope\",\"configurations\":[{}],\
                 \"cores\":null,\"unpinned\":\"none\",\"f2\":{f2},{facts}}}\n",
                configurations.join(",")
            ),
        )
        .unwrap();
        std::fs::write(out.join("preflight-start.txt"), "clocksource tsc\n").unwrap();
        let mut results = String::new();
        for (index, planned) in plan.runs.iter().enumerate() {
            let dir = format!("runs/{index:04}_{}", planned.slug());
            std::fs::create_dir_all(out.join(&dir)).unwrap();
            let count = usize::try_from(planned.run.messages).unwrap();
            let base = 1_000 + u32::try_from(index % 5).unwrap() * 10;
            let data: Vec<u32> = (0..count)
                .map(|i| base + u32::try_from(i).unwrap())
                .collect();
            let mut outcome = Ok(StageSamples {
                send: data.clone(),
                receivers: (0..planned.run.receivers)
                    .map(|receiver| ReceiverSamples {
                        receive: data.iter().map(|v| v + u32::from(receiver) * 10).collect(),
                        receive_callback: vec![7; count],
                        batches: vec![1; count],
                        drops: 0,
                        allocations: 0,
                    })
                    .collect(),
                backpressure: 0,
                ack_timeouts: 0,
                send_allocations: 0,
                messages_per_sample: usize::try_from(planned.messages_per_sample).unwrap(),
                functional_only: false,
                functional_reasons: Vec::new(),
                destination: "127.0.0.1:1".parse().unwrap(),
                cores: Vec::new(),
            });
            let mut preflight = "clocksource tsc\n".to_string();
            edit(planned, index, &mut outcome, &mut preflight);
            std::fs::write(out.join(&dir).join("preflight.txt"), &preflight).unwrap();
            if let Ok(samples) = &outcome {
                let files =
                    std::iter::once(("send.samples".to_string(), Stage::Send, &samples.send))
                        .chain(samples.receivers.iter().zip(0_u16..).map(|(r, receiver)| {
                            (
                                format!("receive-{receiver}.samples"),
                                Stage::Receive { receiver },
                                &r.receive,
                            )
                        }));
                for (file, stage, values) in files {
                    let header = Header {
                        point: planned.point,
                        profile: planned.configuration.clone(),
                        stage,
                        run: planned.round,
                        seed: 0,
                        clock_resolution_ns: 1,
                        warmup: 0,
                        saturated: 0,
                    };
                    samples::write_file(
                        &out.join(&dir).join(&file),
                        &RunSamples {
                            header,
                            samples: values.clone(),
                        },
                    )
                    .unwrap();
                }
                for (receiver, r) in samples.receivers.iter().enumerate() {
                    let callback: Vec<String> =
                        r.receive_callback.iter().map(u32::to_string).collect();
                    std::fs::write(
                        out.join(&dir).join(format!("receive-{receiver}.rx")),
                        format!(
                            "affinity 0\ndrops 0\nbatches 1\ncallback {}\n",
                            callback.join(",")
                        ),
                    )
                    .unwrap();
                }
            }
            results.push_str(&result_line(
                index,
                planned,
                &dir,
                Duration::from_millis(1),
                &outcome,
            ));
            results.push('\n');
        }
        // The fixture stands for a timing build's runs, whatever this test
        // build is.
        let results = results.replace(
            &format!("\"build\":\"{}\"", crate::wire::stage::BUILD),
            "\"build\":\"timing\"",
        );
        std::fs::write(out.join("results.jsonl"), results).unwrap();
        out
    }

    fn none(_: &PlannedRun, _: usize, _: &mut Result<StageSamples, BenchError>, _: &mut String) {}

    fn plain(name: &str) -> std::path::PathBuf {
        fixture(name, "E1", MANIFEST_SHA256, ELIGIBLE, None, &none)
    }

    fn error_of(out: &Path) -> String {
        analyze(out).err().map(|e| e.0).unwrap_or_default()
    }

    #[test]
    fn a_measured_directory_is_decided_point_by_point() {
        let out = plain("ok");
        let analysis = write(&out).unwrap();
        assert_eq!(analysis.points.len(), 8);
        // W5 expands its one sequence of 21 messages to exactly N = 10.
        let w5 = analysis
            .points
            .iter()
            .find(|p| p.point.shape == Shape::W5)
            .unwrap();
        assert!(w5.runs.iter().all(|run| run.n == 10));
        // The decision sample is send plus receive (M-5a): run 0's largest
        // is 2 * (1000 + 9).
        let first = &analysis.points[0].runs[0];
        assert_eq!(first.quantiles[2], Some(2_018));
        assert_eq!(first.callback_p999, Some(7));
        // E1 decides, so every point has its interval; the grade still
        // refuses the provisional E_max and the small N.
        assert!(
            analysis
                .points
                .iter()
                .all(|p| p.result.as_ref().is_some_and(|r| r.bootstrap.is_some()))
        );
        assert!(!analysis.decision_grade());
        let report = read(&out.join("report.md")).unwrap();
        assert!(report.contains(MANIFEST_SHA256));
        assert!(report.contains(INSUFFICIENT));
        assert!(report.contains("Tie breakers (8.7)"));
        assert!(report.contains("pooled p99.9"));
        let json = read(&out.join("analysis.json")).unwrap();
        assert!(json.trim().starts_with('{') && json.trim().ends_with('}'));
        assert!(json.contains("\"decision_grade\":false"));
        assert!(json.contains("\"seed\":null"));
        assert!(json.contains("\"p999\":2018"));
        assert!(report.contains("seed: none (RunWelchT is deterministic)"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn an_ineligible_host_never_reaches_decision_grade() {
        let facts = "\"e_max_status\":\"decided\",\"eligible\":false,\
                     \"ineligible\":[\"clock_source\\thpet\"],\"host_record\":null";
        let out = fixture("ineligible", "E1", MANIFEST_SHA256, facts, None, &none);
        let analysis = write(&out).unwrap();
        assert_eq!(analysis.e_max, EMax::Decided(64));
        assert_eq!(
            analysis.ineligible,
            [Ineligible::ClockSource("hpet".into())]
        );
        let Grade::NotDecisionGrade(reasons) = &analysis.grade else {
            panic!("an ineligible host was graded decision");
        };
        assert!(
            reasons.contains(&decision::GradeReason::Ineligible(Ineligible::ClockSource(
                "hpet".into()
            )))
        );
        assert!(!reasons.contains(&decision::GradeReason::ProvisionalEMax));
        assert!(!analysis.decision_grade());
        let report = read(&out.join("report.md")).unwrap();
        assert!(report.contains("F1: ineligible"));
        assert!(report.contains("clock source hpet, not tsc"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn functional_reasons_block_a_decision() {
        let out = fixture(
            "functional",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            &|_, index, outcome, _| {
                if let (0, Ok(samples)) = (index, outcome) {
                    samples.functional_only = true;
                    samples.functional_reasons = vec!["rx not pinned".into()];
                }
            },
        );
        let analysis = analyze(&out).unwrap();
        assert_eq!(analysis.blockers, ["rx not pinned"]);
        assert!(!analysis.decision_grade());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_slower_b_loses_an_asymmetric_a_a() {
        let out = fixture(
            "asymmetric",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            &|planned, _, outcome, _| {
                if let (true, Ok(samples)) = (planned.configuration == "trusted-b", outcome) {
                    for value in samples.send.iter_mut().chain(
                        samples
                            .receivers
                            .iter_mut()
                            .flat_map(|r| r.receive.iter_mut()),
                    ) {
                        *value *= 2;
                    }
                }
            },
        );
        let analysis = analyze(&out).unwrap();
        assert!(
            analysis
                .points
                .iter()
                .all(|p| p.outcome == Outcome::Win(Side::A)),
            "{:?}",
            analysis
                .points
                .iter()
                .map(|p| &p.outcome)
                .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn an_f2_point_is_decided_on_its_slowest_receiver() {
        let out = fixture_with(
            "f2",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            |o| o.f2 = true,
            &none,
        );
        let analysis = write(&out).unwrap();
        assert_eq!(analysis.points.len(), 16);
        let f2 = analysis
            .points
            .iter()
            .find(|p| matches!(p.point.fanout, Fanout::F2 { receivers: 4 }))
            .unwrap();
        let f1 = analysis
            .points
            .iter()
            .find(|p| {
                p.point.shape == f2.point.shape
                    && p.point.load == f2.point.load
                    && p.point.fanout == Fanout::F1
            })
            .unwrap();
        // The slowest of 4 receivers is 30 ns slower than receiver 0.
        assert_eq!(
            f2.runs[0].quantiles[2].unwrap(),
            f1.runs[0].quantiles[2].unwrap() + 30
        );
        assert_eq!(f2.runs[0].receivers.len(), 4);
        let report = read(&out.join("report.md")).unwrap();
        assert!(report.contains("partial: no SM/NAK (P2.7)"));
        assert!(report.contains("effective quantile p99.975"));
        assert!(report.contains(&format!("### {}: reported only (M-6); ", f2.point)));
        // Each receiver's own p99.9: run 0's are 1009, 1019, 1029, 1039.
        let own = format!(
            "- run {} receivers' own p99.9: [1009, 1019, 1029, 1039] ns",
            f2.runs[0].index
        );
        assert!(report.contains(&own), "{own}");
        assert!(report.contains(&format!("- {}: reported only (M-6", f2.point)));
        // F2 stays reported only (M-6): the overall excludes it.
        assert!(analysis.overall.reported_only.contains(&f2.point));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_synthetic_check_is_report_only_with_its_e4_interval() {
        // a = synthetic-500 adds 1000 ns to every decision sample.
        let out = fixture_with(
            "synthetic",
            "E4",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            |o| *o = o.clone().with_synthetic_check(),
            &|planned, _, outcome, _| {
                if let (true, Ok(samples)) = (planned.configuration == "synthetic-500", outcome) {
                    for value in samples.send.iter_mut() {
                        *value += 1_000;
                    }
                }
            },
        );
        let header = read(&out.join("measure.json")).unwrap();
        std::fs::write(
            out.join("measure.json"),
            header.replace("\"build\":\"timing\"", "\"build\":\"timing+synthetic\""),
        )
        .unwrap();
        let results = read(&out.join("results.jsonl")).unwrap();
        std::fs::write(
            out.join("results.jsonl"),
            results.replace("\"build\":\"timing\"", "\"build\":\"timing+synthetic\""),
        )
        .unwrap();
        // Without the flag, E4 stops at the environment: no interval.
        let plain = analyze(&out).unwrap();
        assert!(plain.points.iter().all(|p| p.report_only.is_none()));
        let analysis = write_with(&out, true).unwrap();
        for point in &analysis.points {
            assert!(matches!(
                point.outcome,
                Outcome::NotDemonstrated(Cause::Environment(Environment::E4))
            ));
            let report_only = point.report_only.as_ref().unwrap();
            // The slower a loses; its added latency is the 1000 ns.
            assert_eq!(
                report_only.outcome,
                Outcome::Win(Side::B),
                "{}",
                point.point
            );
            let added = report_only.bootstrap.as_ref().unwrap().added_a.point;
            // About 1000 ns: the runs' own offsets differ by a few.
            assert!(
                matches!(added, stats::Value::Finite(ns) if (980..=1_020).contains(&ns)),
                "{}: {added:?}",
                point.point
            );
        }
        // Never graded or counted: the overall stays without a decided
        // point, and the synthetic build and profile block a decision.
        assert!(analysis.overall.wins_a.is_empty() && analysis.overall.wins_b.is_empty());
        assert!(!analysis.decision_grade());
        // The E4 interval leaves the grade as it is: E4 still does not
        // decide (M3).
        let Grade::NotDecisionGrade(reasons) = &analysis.grade else {
            panic!("graded {:?}", analysis.grade);
        };
        assert!(reasons.contains(&decision::GradeReason::Environment(Environment::E4)));
        assert!(
            analysis
                .blockers
                .iter()
                .any(|b| b.starts_with(SYNTHETIC_BLOCKER) && b.contains("timing+synthetic build"))
        );
        assert!(
            analysis
                .blockers
                .iter()
                .any(|b| *b == format!("{SYNTHETIC_BLOCKER}: synthetic-500"))
        );
        let report = read(&out.join("report.md")).unwrap();
        assert!(report.contains("**report only, E4**"));
        // Every verdict a synthetic build prints says so, on any
        // environment.
        for line in report.lines().filter(|line| line.starts_with("### ")) {
            assert!(line.contains(SYNTHETIC_TAG), "{line}");
        }
        let overall = report
            .lines()
            .skip_while(|line| !line.starts_with("## Overall"))
            .nth(2)
            .unwrap();
        assert!(overall.starts_with(SYNTHETIC_TAG), "{overall}");
        // The p50 sanity check sees the 1000 ns too: a's p50 is 1000 above.
        assert!(
            report.contains(
                "p50, report only, not the manifest statistic (E4 sanity): a - trusted 996 ns"
            ),
            "{report}"
        );
        assert!(report.contains("adds about 2 × 500 = 1000 ns"));
        let json = read(&out.join("analysis.json")).unwrap();
        assert!(json.contains("\"interval_on_e4\":true"));
        assert!(json.contains("\"label\":\"report only, E4\""));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn another_manifest_is_refused() {
        let out = fixture("hash", "E4", &"0".repeat(64), ELIGIBLE, None, &none);
        assert!(error_of(&out).contains("measured under manifest"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn the_allocation_build_never_feeds_timing() {
        let out = plain("alloc-build");
        let header = read(&out.join("measure.json")).unwrap();
        std::fs::write(
            out.join("measure.json"),
            header.replace("\"build\":\"timing\"", "\"build\":\"alloc-count\""),
        )
        .unwrap();
        assert!(error_of(&out).contains("only a timing build"));
        std::fs::write(out.join("measure.json"), &header).unwrap();
        let results = read(&out.join("results.jsonl")).unwrap();
        std::fs::write(
            out.join("results.jsonl"),
            results.replacen("\"build\":\"timing\"", "\"build\":\"alloc-count\"", 1),
        )
        .unwrap();
        assert!(error_of(&out).contains("build of measure.json"));
        std::fs::write(out.join("results.jsonl"), &results).unwrap();
        // The allocation run's own file is reported, never decided on; it
        // must cover exactly the measured points, from the same commit.
        let measured: Vec<String> = analyze(&out)
            .unwrap()
            .points
            .iter()
            .map(|p| p.point.to_string())
            .collect();
        let alloc = |commit: &str, points: &[String]| {
            let entries: Vec<String> = points
                .iter()
                .map(|point| format!("\"{point}\\tsend=0 receive=0\""))
                .collect();
            std::fs::write(
                out.join("alloc.json"),
                format!(
                    "{{\"build\":\"alloc-count\",\"manifest_sha256\":\"{MANIFEST_SHA256}\",\
                     \"commit\":\"{commit}\",\"points\":[{}]}}\n",
                    entries.join(",")
                ),
            )
            .unwrap();
        };
        alloc("c", &[]);
        assert!(error_of(&out).contains("alloc.json covers"));
        alloc("c", &measured[..1]);
        assert!(error_of(&out).contains("alloc.json covers"));
        let mut foreign = measured.clone();
        foreign[0] = "W2/R1/F1".to_string();
        alloc("c", &foreign);
        assert!(error_of(&out).contains("alloc.json covers"));
        alloc("other", &measured);
        assert!(error_of(&out).contains("from commit other"));
        alloc("c", &measured);
        let analysis = write(&out).unwrap();
        assert_eq!(
            analysis.allocations.as_ref().map(Vec::len),
            Some(measured.len())
        );
        let report = read(&out.join("report.md")).unwrap();
        assert!(report.contains("zero allocations on both stages at every point"));
        let json = read(&out.join("analysis.json")).unwrap();
        assert!(json.contains("\"allocations\":[\""), "{json}");
        // Only an absent file means not measured: an unreadable one is
        // refused.
        std::fs::remove_file(out.join("alloc.json")).unwrap();
        std::fs::create_dir(out.join("alloc.json")).unwrap();
        assert!(error_of(&out).starts_with("alloc.json:"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn faults_not_off_are_refused() {
        let out = plain("faults");
        let header = read(&out.join("measure.json")).unwrap();
        std::fs::write(
            out.join("measure.json"),
            header.replace("\"faults\":\"off\"", "\"faults\":\"on\""),
        )
        .unwrap();
        assert!(error_of(&out).contains("faults off"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_failed_run_leaves_its_point_not_demonstrated() {
        let out = fixture(
            "failed",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            &|_, index, outcome, _| {
                if index == 4 {
                    *outcome = Err(BenchError("orphan sequence 9 (M-11)".into()));
                }
            },
        );
        let analysis = analyze(&out).unwrap();
        let first = analysis.points.first().unwrap();
        assert!(
            matches!(&first.outcome, Outcome::NotDemonstrated(Cause::Other(cause)) if cause.contains("run 4: orphan")),
            "{:?}",
            first.outcome
        );
        assert!(analysis.points.get(1).is_some_and(|p| p.result.is_some()));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn preflight_drift_names_the_run_and_the_field() {
        let out = fixture(
            "drift",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            None,
            &|_, index, _, preflight| {
                if index == 7 {
                    *preflight = "clocksource hpet\n".to_string();
                }
            },
        );
        let analysis = analyze(&out).unwrap();
        assert!(
            analysis
                .drift
                .iter()
                .any(|d| d.starts_with("run 7 ") && d.contains("clocksource: tsc -> hpet")),
            "{:?}",
            analysis.drift
        );
        // Run 8 returns to tsc: it drifted from the previous run.
        assert!(
            analysis
                .drift
                .iter()
                .any(|d| d.starts_with("run 8 ") && d.contains("previous"))
        );
        assert!(
            analysis
                .blockers
                .iter()
                .any(|b| b.starts_with("preflight drift"))
        );
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn every_run_is_compared_with_the_host_record() {
        let record =
            "# h\n\n## Preflight fields (4.3)\n\nfields:\n\n```text\nclocksource hpet\n```\n";
        let out = fixture(
            "record",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            Some(record),
            &none,
        );
        let analysis = analyze(&out).unwrap();
        assert_eq!(analysis.host_record.as_deref(), Some("/records/h.md"));
        assert!(
            analysis.drift.iter().any(|d| d.starts_with("run 0 ")
                && d.contains("against the host record: clocksource: hpet -> tsc")),
            "{:?}",
            analysis.drift
        );
        let out_blockless = fixture(
            "record-blockless",
            "E1",
            MANIFEST_SHA256,
            ELIGIBLE,
            Some("# h\n"),
            &none,
        );
        let analysis = analyze(&out_blockless).unwrap();
        assert!(
            analysis
                .blockers
                .iter()
                .any(|b| b.contains("no preflight fields"))
        );
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&out_blockless);
    }

    #[test]
    fn results_that_are_not_the_plan_are_refused() {
        let out = plain("swap");
        let results = read(&out.join("results.jsonl")).unwrap();
        let swapped = results.replacen(
            "\"configuration\":\"trusted\"",
            "\"configuration\":\"trusted-b\"",
            1,
        );
        std::fs::write(out.join("results.jsonl"), swapped).unwrap();
        assert!(error_of(&out).contains("the plan has"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn swapped_directories_and_files_are_refused() {
        // Two lines naming each other's directories.
        let out = plain("dirs");
        let results = read(&out.join("results.jsonl")).unwrap();
        let mut lines: Vec<String> = results.lines().map(ToString::to_string).collect();
        let dir = |line: &str| {
            Object(parse_object(line).unwrap())
                .string("dir")
                .unwrap()
                .to_string()
        };
        let (first, second) = (dir(&lines[0]), dir(&lines[1]));
        lines[0] = lines[0].replace(&first, &second);
        lines[1] = lines[1].replace(&second, &first);
        std::fs::write(out.join("results.jsonl"), lines.join("\n") + "\n").unwrap();
        assert!(error_of(&out).contains("the plan has runs/0000"));
        let _ = std::fs::remove_dir_all(&out);
        // The send and receive files of one run swapped.
        let out = plain("files");
        let run = out.join(&first);
        std::fs::rename(run.join("send.samples"), run.join("tmp")).unwrap();
        std::fs::rename(run.join("receive-0.samples"), run.join("send.samples")).unwrap();
        std::fs::rename(run.join("tmp"), run.join("receive-0.samples")).unwrap();
        assert!(error_of(&out).contains("is not the planned run"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn line_fields_must_match_the_plan_and_the_files() {
        let out = plain("fields");
        let results = read(&out.join("results.jsonl")).unwrap();
        std::fs::write(
            out.join("results.jsonl"),
            results.replacen("\"send_missing\":0", "\"send_missing\":3", 1),
        )
        .unwrap();
        assert!(error_of(&out).contains("missing counts differ"));
        std::fs::write(
            out.join("results.jsonl"),
            results.replacen("\"functional_only\":false", "\"functional_only\":true", 1),
        )
        .unwrap();
        assert!(error_of(&out).contains("functional_only contradicts"));
        std::fs::write(
            out.join("results.jsonl"),
            results.replacen("\"surplus\":0", "\"surplus\":1", 1),
        )
        .unwrap();
        assert!(error_of(&out).contains("surplus"));
        let _ = std::fs::remove_dir_all(&out);
    }
}
