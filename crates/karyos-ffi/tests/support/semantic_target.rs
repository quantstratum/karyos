// SPDX-License-Identifier: Apache-2.0

//! The reference implementation of the semantic target ledger
//! (`conformance/FORMAT.md`, Semantic target ledger; ADR-0139;
//! karyos#1475): the coverage manifest, the runner's checks in their order,
//! the proof ledger, and the release gate that derives the result again.
//!
//! It is test code of this crate. A result of it over fixture pins is a
//! control of the contract, never a binding's evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::semantic_harness::{
    SemanticOutcome, SuiteSource, SuiteStage, ValidatedScenario, ValidatedSuite,
    effective_semantic_since, suite_hash, validate_suite_staged,
};
use super::sha256;
use crate::{
    FEATURES, Layer, MAX_LINE_BYTES, STEPS, feature_runs_on, runs, suite_runs_on, try_tokens,
};

/// The third line of a FORMAT.md that holds the contract.
pub const MARKER: &str = "<!-- semantic-target-ledger: 1 -->";
/// What every version of that marker starts with.
const MARKER_NAME: &str = "semantic-target-ledger:";
/// The first line of a manifest this implementation reads.
const MANIFEST_VERSION: &str = "manifest 1";
/// What a ledger this implementation reads starts with.
const LEDGER_VERSION: &str = "ledger 1 ";
/// The most bytes of a manifest, a report or a ledger.
const MAX_EVIDENCE_BYTES: usize = 1024 * 1024;

/// karyos-ffi in the core's tagged source, the prefix of every source path.
const FFI: &str = "crates/karyos-ffi/";
/// The file that declares the ABI version of a core release.
pub const VERSION_SOURCE: &str = "crates/karyos-ffi/abi/manifest.txt";
/// The C header, whose status names a parser checks.
pub const HEADER_SOURCE: &str = "crates/karyos-ffi/include/karyos.h";
/// The released ABI manifests, which a `released` scenario names.
pub const RELEASED_SOURCES: &str = "crates/karyos-ffi/abi/released/";

/// The rows whose ABI layer scenarios are the C control of a callback
/// contract, which ADR-0067 makes every binding's: never `abi-only`.
const CALLBACK_ROWS: [&str; 2] = ["reentrant poll", "bounded poll stops on callback failure"];

/// A failed check: its name (FORMAT.md, Checks) and what it found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetError {
    pub name: &'static str,
    pub detail: String,
}

fn fail(name: &'static str, detail: impl Into<String>) -> TargetError {
    TargetError {
        name,
        detail: detail.into(),
    }
}

/// Whether a suite's own FORMAT.md holds the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contract {
    /// Its third line is [`MARKER`].
    Held,
    /// It has no marker: only its released text applies.
    Unextended,
}

/// Reads the eligibility marker of a FORMAT.md: its third line, blank in an
/// unextended text.
///
/// # Errors
///
/// Any other third line, or a comment line after it: a marker indented,
/// misspelled, misplaced, given twice or of another version is never read as
/// an unextended text.
pub fn contract_of(format: &str) -> Result<Contract, String> {
    let third = format.lines().nth(2).unwrap_or_default();
    let contract = match third {
        MARKER => Contract::Held,
        blank if blank.trim().is_empty() => Contract::Unextended,
        other => {
            return Err(format!(
                "FORMAT.md:3: `{other}` is neither `{MARKER}` nor blank"
            ));
        }
    };
    let comment = |line: &str| line.trim_start().starts_with("<!--");
    let mut later = format.lines().enumerate().skip(3);
    if let Some((at, line)) = later.find(|(_, line)| comment(line)) {
        return Err(format!("FORMAT.md:{}: `{line}` after line 3", at + 1));
    }
    // The marker on line 1 or 2 is misplaced too.
    if format
        .lines()
        .take(2)
        .any(|line| line.contains(MARKER_NAME))
    {
        return Err(format!("`{MARKER}` is not on line 3 of FORMAT.md"));
    }
    Ok(contract)
}

/// The tagged source of a core release, as far as a semantic runner and the
/// gate read it.
#[derive(Debug, Clone)]
pub struct Release {
    /// `None` for a branch head or a working tree, which is no pin source.
    pub tag: Option<String>,
    pub commit: String,
    /// The suite's files by their path under `conformance/`.
    pub suite: Vec<(String, Vec<u8>)>,
    /// Every other file, by its path from the repository's root.
    pub sources: BTreeMap<String, Vec<u8>>,
}

impl Release {
    /// Reads karyos-ffi's crate at `root` as the source of `tag`.
    ///
    /// # Errors
    ///
    /// A file that cannot be read.
    pub fn load(root: &Path, tag: Option<&str>, commit: &str) -> Result<Self, String> {
        let suite = SuiteSource::load_from_crate_root(root)?;
        let mut sources = BTreeMap::from([(
            HEADER_SOURCE.to_owned(),
            suite.header_text.clone().into_bytes(),
        )]);
        for (version, text) in &suite.released_manifests {
            sources.insert(
                format!("{RELEASED_SOURCES}{version}.txt"),
                text.clone().into_bytes(),
            );
        }
        // The version source, and the file of the test an `outside` row names.
        for path in ["abi/manifest.txt", "src/abi/tests.rs"] {
            let bytes = std::fs::read(root.join(path)).map_err(|e| format!("read {path}: {e}"))?;
            sources.insert(format!("{FFI}{path}"), bytes);
        }
        Ok(Self {
            tag: tag.map(str::to_owned),
            commit: commit.to_owned(),
            suite: suite.files,
            sources,
        })
    }

    fn text(&self, path: &str) -> Result<&str, String> {
        let bytes = self
            .sources
            .get(path)
            .ok_or_else(|| format!("{path} is absent"))?;
        std::str::from_utf8(bytes).map_err(|e| format!("{path} is not UTF-8: {e}"))
    }

    fn suite_text(&self, name: &str) -> Result<&str, String> {
        let (_, bytes) = self
            .suite
            .iter()
            .find(|(path, _)| path == name)
            .ok_or_else(|| format!("the suite has no {name}"))?;
        std::str::from_utf8(bytes).map_err(|e| format!("{name} is not UTF-8: {e}"))
    }

    /// The contract the suite's own FORMAT.md holds.
    ///
    /// # Errors
    ///
    /// As [`contract_of`], and a FORMAT.md that is absent or unreadable.
    pub fn contract(&self) -> Result<Contract, String> {
        contract_of(self.suite_text("FORMAT.md")?)
    }

    /// The paths a pin must name: the version source, the header and every
    /// released ABI manifest, with the role of each.
    fn validation_sources(&self) -> BTreeMap<String, &'static str> {
        let mut paths = BTreeMap::from([
            (VERSION_SOURCE.to_owned(), "abi-version"),
            (HEADER_SOURCE.to_owned(), "header"),
        ]);
        for path in self.sources.keys() {
            if path.starts_with(RELEASED_SOURCES) {
                paths.insert(path.clone(), "released-abi");
            }
        }
        paths
    }

    /// The ABI version the release declares: the one `abi_version=` line,
    /// the first, of [`VERSION_SOURCE`].
    ///
    /// # Errors
    ///
    /// A file that is absent, or declares no version or more than one.
    pub fn declared_abi(&self) -> Result<[u32; 3], String> {
        let text = self.text(VERSION_SOURCE)?;
        let first = text.lines().next().unwrap_or_default();
        let count = text
            .lines()
            .filter(|line| line.starts_with("abi_version="))
            .count();
        let version: Option<Vec<u32>> = first
            .strip_prefix("abi_version=")
            .filter(|_| count == 1)
            .and_then(|version| version.split('.').map(|part| part.parse().ok()).collect());
        version
            .and_then(|parts| <[u32; 3]>::try_from(parts).ok())
            .ok_or_else(|| format!("{VERSION_SOURCE}:1: no single `abi_version=MAJOR.MINOR.PATCH`"))
    }

    fn suite_source(&self) -> Result<SuiteSource, String> {
        let mut released_manifests = BTreeMap::new();
        for path in self.sources.keys() {
            if let Some(version) = path
                .strip_prefix(RELEASED_SOURCES)
                .and_then(|name| name.strip_suffix(".txt"))
            {
                released_manifests.insert(version.to_owned(), self.text(path)?.to_owned());
            }
        }
        Ok(SuiteSource {
            files: self.suite.clone(),
            header_text: self.text(HEADER_SOURCE)?.to_owned(),
            released_manifests,
        })
    }
}

/// Whether `text` is `digits` hexadecimal digits in lower case: the one
/// spelling of a digest or a commit, so that two are equal as text exactly
/// when they are equal.
fn is_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What a semantic runner pins before a run.
#[derive(Debug, Clone)]
pub struct Pin {
    pub tag: Option<String>,
    pub commit: String,
    pub core_release: String,
    pub protocol: u64,
    pub suite: String,
    /// The digest of each validation source, by path.
    pub sources: BTreeMap<String, String>,
    /// The reviewed manifest's digest; `None` only at B0.
    pub manifest: Option<String>,
}

impl Pin {
    /// A tag names the release it is of: any other identity is no pin
    /// source, whatever its files say.
    pub fn is_tagged(&self, release: &Release) -> bool {
        self.tag == release.tag
            && self.tag == Some(format!("v{}", self.core_release))
            && self.commit == release.commit
            && is_hex(&self.commit, 40)
    }
}

/// What the crates a runner links report, and the ABI version it compares
/// scenarios with.
#[derive(Debug, Clone)]
pub struct Linked {
    pub core_release: String,
    pub protocol: u64,
    pub abi: [u32; 3],
}

/// The driver a run used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver {
    /// `released`, `nightly` or another name the binding SPEC gives.
    pub kind: String,
    pub revision: String,
    /// The SHA-256 of its artifact.
    pub artifact: String,
}

/// Who ran what, for which step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Its index in [`STEPS`].
    pub step: usize,
    pub binding: String,
    pub revision: String,
    pub platform: String,
    pub driver: Driver,
    /// The run is presented as a pass or as coverage of its step.
    pub as_pass: bool,
}

/// Each feature of the format, once: offered with its provisioning, or
/// absent with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Features {
    offered: BTreeMap<String, String>,
    absent: BTreeMap<String, String>,
}

impl Features {
    /// # Errors
    ///
    /// A feature unknown, given twice or given in neither list.
    pub fn new(
        offered: BTreeMap<String, String>,
        absent: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        for feature in offered.keys().chain(absent.keys()) {
            if !FEATURES.contains(&feature.as_str()) {
                return Err(format!("unknown feature `{feature}`"));
            }
        }
        for feature in FEATURES {
            if offered.contains_key(feature) == absent.contains_key(feature) {
                return Err(format!("`{feature}` is not either offered or absent"));
            }
        }
        Ok(Self { offered, absent })
    }

    fn step_line(&self, step: &str) -> String {
        let list = |features: &BTreeMap<String, String>| {
            if features.is_empty() {
                "none".to_owned()
            } else {
                features.keys().cloned().collect::<Vec<_>>().join(" ")
            }
        };
        format!(
            "step {step} offers {} absent {}",
            list(&self.offered),
            list(&self.absent)
        )
    }
}

// The manifest.

/// An index row's disposition, as the manifest repeats it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RowDisposition {
    Scenarios(Vec<String>),
    Pending(String),
    /// The file under karyos-ffi and the test its index entry names.
    Outside(String, String),
}

#[derive(Debug, Clone)]
struct Row {
    name: String,
    disposition: RowDisposition,
    behaviours: Vec<String>,
    /// Why the row holds no obligation above the C ABI.
    none: Option<String>,
}

#[derive(Debug, Clone)]
struct Behaviour {
    id: String,
    row: String,
    step: usize,
    clause: String,
    features: Vec<String>,
    /// The clause that permits the absence of `features`.
    absence: Option<String>,
    scenarios: Vec<String>,
    /// Why no scenario of the suite covers it.
    uncovered: Option<String>,
}

#[derive(Debug, Clone)]
enum Use {
    Covers(Vec<String>),
    Tied(Vec<String>),
    AbiOnly(String),
}

/// When a feature may be absent.
#[derive(Debug, Clone)]
struct FeatureRule {
    /// From this step the binding ships its surface.
    ships: Option<usize>,
    /// The clause that permits its absence before then.
    absent: Option<String>,
}

/// A coverage manifest (FORMAT.md, Coverage manifest).
#[derive(Debug, Clone)]
pub struct Manifest {
    binding: String,
    spec: String,
    revision: String,
    suite: String,
    core: String,
    protocol: String,
    platform: String,
    steps: Vec<usize>,
    features: BTreeMap<String, FeatureRule>,
    rows: Vec<Row>,
    behaviours: Vec<Behaviour>,
    scenarios: BTreeMap<String, Use>,
}

/// Where a behaviour stands at the declared step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    NotDue,
    Due,
    FeatureAbsent,
}

fn step_index(name: &str) -> Result<usize, String> {
    STEPS
        .iter()
        .position(|step| *step == name)
        .ok_or_else(|| format!("unknown step `{name}`"))
}

/// The fields of a manifest line: `name=value` tokens, each of `allowed`,
/// once and not empty.
fn fields(tokens: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut fields = BTreeMap::new();
    for token in tokens {
        let (name, raw) = token
            .split_once('=')
            .ok_or_else(|| format!("`{token}` is not name=value"))?;
        if !allowed.contains(&name) {
            return Err(format!("unknown field `{name}`"));
        }
        let value = unquote(raw)?;
        if value.trim().is_empty() {
            return Err(format!("`{name}` is empty"));
        }
        if fields.insert(name.to_owned(), value).is_some() {
            return Err(format!("`{name}` given twice"));
        }
    }
    Ok(fields)
}

fn unquote(raw: &str) -> Result<String, String> {
    let Some(inner) = raw.strip_prefix('"') else {
        return if raw.contains('"') {
            Err(format!("`{raw}` mixes a word and a string"))
        } else {
            Ok(raw.to_owned())
        };
    };
    let mut value = String::new();
    let mut chars = inner.chars();
    loop {
        match chars.next() {
            Some('"') if chars.as_str().is_empty() => return Ok(value),
            Some('\\') => value.extend(chars.next()),
            Some('"') | None => return Err(format!("`{raw}` is not one string")),
            Some(c) => value.push(c),
        }
    }
}

/// `text` as one quoted token of one line.
fn quote(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("\"{}\"", line.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A list of names separated by spaces, none twice.
fn names(list: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = list.split_whitespace().map(str::to_owned).collect();
    let unique: BTreeSet<&String> = names.iter().collect();
    if unique.len() != names.len() {
        return Err(format!("a name twice in `{list}`"));
    }
    Ok(names)
}

fn take(fields: &mut BTreeMap<String, String>, name: &str) -> Result<String, String> {
    fields.remove(name).ok_or_else(|| format!("no `{name}`"))
}

/// Exactly one of the `choices`, by its name.
fn one_of<'a>(
    fields: &mut BTreeMap<String, String>,
    choices: &[&'a str],
) -> Result<(&'a str, String), String> {
    let mut given = choices
        .iter()
        .filter_map(|name| fields.remove(*name).map(|value| (*name, value)));
    match (given.next(), given.next()) {
        (Some(one), None) => Ok(one),
        _ => Err(format!("needs exactly one of {}", choices.join(", "))),
    }
}

/// A set-once slot of a manifest header line.
fn once<T>(slot: &mut Option<T>, value: T, keyword: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("`{keyword}` given twice"));
    }
    Ok(())
}

impl Manifest {
    /// Parses a manifest and checks everything that needs no suite.
    ///
    /// # Errors
    ///
    /// The first breach of FORMAT.md, Coverage manifest, with its line
    /// where one line holds it.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_EVIDENCE_BYTES {
            return Err(format!("over {MAX_EVIDENCE_BYTES} bytes"));
        }
        let mut lines = text.lines().enumerate().filter_map(|(at, line)| {
            let line = line.trim();
            (!line.is_empty() && !line.starts_with('#')).then_some((at + 1, line))
        });
        match lines.next() {
            Some((_, first)) if first == MANIFEST_VERSION => {}
            other => return Err(format!("not a `{MANIFEST_VERSION}`: {other:?}")),
        }
        let (mut binding, mut target, mut steps) = (None, None, None);
        let mut features = BTreeMap::new();
        let mut rows: Vec<Row> = Vec::new();
        let mut behaviours: Vec<Behaviour> = Vec::new();
        let mut scenarios = BTreeMap::new();
        for (number, line) in lines {
            let at = format!("manifest:{number}");
            let on_line = |error: String| format!("{at}: {error}");
            if line.len() > MAX_LINE_BYTES {
                return Err(on_line(format!("over {MAX_LINE_BYTES} bytes")));
            }
            let tokens = try_tokens(line, &at)?;
            let Some((keyword, rest)) = tokens.split_first() else {
                continue;
            };
            match keyword.as_str() {
                "binding" => {
                    let given = fields(rest, &["name", "spec", "revision"]).map_err(on_line)?;
                    once(&mut binding, given, keyword).map_err(on_line)?;
                }
                "target" => {
                    let given = fields(rest, &["suite", "core", "protocol", "platform"])
                        .map_err(on_line)?;
                    once(&mut target, given, keyword).map_err(on_line)?;
                }
                "steps" => {
                    let given: Vec<usize> = rest
                        .iter()
                        .map(|name| step_index(name))
                        .collect::<Result<_, _>>()
                        .map_err(on_line)?;
                    if given.is_empty() || !given.is_sorted_by(|a, b| a < b) {
                        return Err(on_line("the steps are not ascending".to_owned()));
                    }
                    once(&mut steps, given, keyword).map_err(on_line)?;
                }
                "feature" => {
                    let (name, rule) = Self::feature(rest).map_err(on_line)?;
                    if features.insert(name.clone(), rule).is_some() {
                        return Err(on_line(format!("feature `{name}` given twice")));
                    }
                }
                "row" => {
                    let row = Self::row(rest).map_err(on_line)?;
                    if rows.iter().any(|known| known.name == row.name) {
                        return Err(on_line(format!("row `{}` given twice", row.name)));
                    }
                    rows.push(row);
                }
                "behaviour" => {
                    let behaviour = Self::behaviour(rest).map_err(on_line)?;
                    if behaviours.iter().any(|known| known.id == behaviour.id) {
                        return Err(on_line(format!("behaviour `{}` given twice", behaviour.id)));
                    }
                    behaviours.push(behaviour);
                }
                "scenario" => {
                    let mut given =
                        fields(rest, &["id", "covers", "tied", "abi-only"]).map_err(on_line)?;
                    let id = take(&mut given, "id").map_err(on_line)?;
                    let (name, value) =
                        one_of(&mut given, &["covers", "tied", "abi-only"]).map_err(on_line)?;
                    let entry = match name {
                        "covers" => Use::Covers(names(&value).map_err(on_line)?),
                        "tied" => Use::Tied(names(&value).map_err(on_line)?),
                        _ => Use::AbiOnly(value),
                    };
                    if scenarios.insert(id.clone(), entry).is_some() {
                        return Err(on_line(format!("scenario `{id}` given twice")));
                    }
                }
                other => return Err(on_line(format!("unknown keyword `{other}`"))),
            }
        }
        let mut binding = binding.ok_or("no `binding` line")?;
        let mut target = target.ok_or("no `target` line")?;
        let manifest = Self {
            binding: take(&mut binding, "name")?,
            spec: take(&mut binding, "spec")?,
            revision: take(&mut binding, "revision")?,
            suite: take(&mut target, "suite")?,
            core: take(&mut target, "core")?,
            protocol: take(&mut target, "protocol")?,
            platform: take(&mut target, "platform")?,
            steps: steps.ok_or("no `steps` line")?,
            features,
            rows,
            behaviours,
            scenarios,
        };
        manifest.check_references()?;
        Ok(manifest)
    }

    fn feature(tokens: &[String]) -> Result<(String, FeatureRule), String> {
        let mut given = fields(tokens, &["name", "ships", "absent"])?;
        let name = take(&mut given, "name")?;
        if !FEATURES.contains(&name.as_str()) {
            return Err(format!("unknown feature `{name}`"));
        }
        let ships = given
            .remove("ships")
            .map(|step| step_index(&step))
            .transpose()?;
        let absent = given.remove("absent");
        if ships.is_none() && absent.is_none() {
            return Err(format!(
                "feature `{name}` names neither the step that ships it nor the clause that permits its absence"
            ));
        }
        Ok((name, FeatureRule { ships, absent }))
    }

    fn row(tokens: &[String]) -> Result<Row, String> {
        let mut given = fields(
            tokens,
            &[
                "name",
                "scenarios",
                "pending",
                "outside",
                "behaviours",
                "none",
            ],
        )?;
        let name = take(&mut given, "name")?;
        let disposition = match one_of(&mut given, &["scenarios", "pending", "outside"])? {
            ("scenarios", list) => RowDisposition::Scenarios(names(&list)?),
            ("pending", issue) if issue.bytes().all(|b| b.is_ascii_digit()) => {
                RowDisposition::Pending(issue)
            }
            ("outside", test) => match test.split_whitespace().collect::<Vec<_>>().as_slice() {
                [file, test] => RowDisposition::Outside((*file).to_owned(), (*test).to_owned()),
                _ => return Err("`outside` is a file and a test".to_owned()),
            },
            (_, issue) => return Err(format!("`pending` is an issue number, not `{issue}`")),
        };
        let (behaviours, none) = match one_of(&mut given, &["behaviours", "none"])? {
            ("behaviours", list) => (names(&list)?, None),
            (_, reason) => (Vec::new(), Some(reason)),
        };
        Ok(Row {
            name,
            disposition,
            behaviours,
            none,
        })
    }

    fn behaviour(tokens: &[String]) -> Result<Behaviour, String> {
        let mut given = fields(
            tokens,
            &[
                "id",
                "row",
                "step",
                "clause",
                "features",
                "absence",
                "scenarios",
                "uncovered",
            ],
        )?;
        let features = match take(&mut given, "features")?.as_str() {
            "none" => Vec::new(),
            list => names(list)?,
        };
        if let Some(unknown) = features
            .iter()
            .find(|name| !FEATURES.contains(&name.as_str()))
        {
            return Err(format!("unknown feature `{unknown}`"));
        }
        let absence = given.remove("absence");
        if features.is_empty() == absence.is_some() {
            return Err(
                "a feature condition, and only one, names the clause that permits its absence"
                    .to_owned(),
            );
        }
        let (scenarios, uncovered) = match one_of(&mut given, &["scenarios", "uncovered"])? {
            ("scenarios", list) => (names(&list)?, None),
            (_, reason) => (Vec::new(), Some(reason)),
        };
        Ok(Behaviour {
            id: take(&mut given, "id")?,
            row: take(&mut given, "row")?,
            step: step_index(&take(&mut given, "step")?)?,
            clause: take(&mut given, "clause")?,
            features,
            absence,
            scenarios,
            uncovered,
        })
    }

    /// Every reference between entries, both ways.
    fn check_references(&self) -> Result<(), String> {
        for feature in FEATURES {
            if !self.features.contains_key(feature) {
                return Err(format!("feature `{feature}` has no entry"));
            }
        }
        let behaviours: BTreeMap<&str, &Behaviour> = self
            .behaviours
            .iter()
            .map(|behaviour| (behaviour.id.as_str(), behaviour))
            .collect();
        let mut row_of: BTreeMap<&str, &str> = BTreeMap::new();
        for row in &self.rows {
            for id in &row.behaviours {
                if behaviours.get(id.as_str()).map(|known| &known.row) != Some(&row.name) {
                    return Err(format!(
                        "row `{}` lists `{id}`, which is no behaviour of it",
                        row.name
                    ));
                }
            }
            if let RowDisposition::Scenarios(ids) = &row.disposition {
                for id in ids {
                    if row_of.insert(id, &row.name).is_some() {
                        return Err(format!("scenario `{id}` is under two rows"));
                    }
                    if !self.scenarios.contains_key(id) {
                        return Err(format!("scenario `{id}` has no entry"));
                    }
                }
            }
        }
        for behaviour in &self.behaviours {
            let id = &behaviour.id;
            if !self
                .rows
                .iter()
                .any(|row| row.name == behaviour.row && row.behaviours.contains(id))
            {
                return Err(format!("row `{}` does not list `{id}`", behaviour.row));
            }
            if !self.steps.contains(&behaviour.step) {
                return Err(format!(
                    "`{id}` begins at a step the manifest does not name"
                ));
            }
            for feature in &behaviour.features {
                let permitted = self
                    .features
                    .get(feature)
                    .and_then(|rule| rule.absent.as_ref());
                if permitted.is_none() || permitted != behaviour.absence.as_ref() {
                    return Err(format!(
                        "`{id}` and feature `{feature}` name different clauses for its absence"
                    ));
                }
            }
            for scenario in &behaviour.scenarios {
                let covers = matches!(
                    self.scenarios.get(scenario),
                    Some(Use::Covers(covered)) if covered.contains(id)
                );
                if !covers || row_of.get(scenario.as_str()) != Some(&behaviour.row.as_str()) {
                    return Err(format!(
                        "`{id}` names `{scenario}`, which is no semantic scenario of its row that covers it"
                    ));
                }
            }
        }
        for (id, entry) in &self.scenarios {
            let row = row_of
                .get(id.as_str())
                .ok_or_else(|| format!("no row lists scenario `{id}`"))?;
            let (named, covering) = match entry {
                Use::Covers(named) => (named, true),
                Use::Tied(named) => (named, false),
                Use::AbiOnly(_) if CALLBACK_ROWS.contains(row) => {
                    return Err(format!(
                        "`{id}` is the C control of a callback contract, never abi-only"
                    ));
                }
                Use::AbiOnly(_) => continue,
            };
            for name in named {
                let known = behaviours
                    .get(name.as_str())
                    .filter(|behaviour| behaviour.row == *row)
                    .ok_or_else(|| {
                        format!("scenario `{id}` names `{name}`, no behaviour of its row")
                    })?;
                if covering && !known.scenarios.contains(id) {
                    return Err(format!("`{name}` does not name `{id}`, which covers it"));
                }
            }
        }
        Ok(())
    }

    /// Whether each scenario's entry fits its layer in the suite.
    fn check_layers(&self, suite: &ValidatedSuite) -> Result<(), String> {
        for entry in suite.scenarios() {
            let id = &entry.scenario().id;
            match (entry.layer(), self.scenarios.get(id)) {
                (Layer::Semantic, Some(Use::Tied(_) | Use::AbiOnly(_))) => {
                    return Err(format!("semantic scenario `{id}` covers no behaviour"));
                }
                (Layer::Abi, Some(Use::Covers(_))) => {
                    return Err(format!("ABI layer scenario `{id}` has no disposition"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the manifest is the one of this suite, target and platform,
    /// row by row and scenario by scenario.
    fn check_drift(&self, pin: &Pin, claim: &Claim, index: &str) -> Result<(), String> {
        for (what, named, pinned) in [
            ("suite", &self.suite, &pin.suite),
            ("core release", &self.core, &pin.core_release),
            (
                "protocol version",
                &self.protocol,
                &pin.protocol.to_string(),
            ),
            ("platform", &self.platform, &claim.platform),
            ("binding", &self.binding, &claim.binding),
        ] {
            if named != pinned {
                return Err(format!(
                    "the manifest's {what} is `{named}`, the run's `{pinned}`"
                ));
            }
        }
        if claim.step > 0 && !self.steps.contains(&claim.step) {
            return Err(format!("the manifest names no step {}", STEPS[claim.step]));
        }
        let index = raw_index(index);
        for row in &self.rows {
            let covered = index
                .get(row.name.as_str())
                .ok_or_else(|| format!("the index has no row `{}`", row.name))?;
            let words: Vec<&str> = covered.split_whitespace().collect();
            let same = match &row.disposition {
                RowDisposition::Scenarios(ids) => ids.iter().eq(words.iter()),
                RowDisposition::Pending(issue) => {
                    words.starts_with(&["pending", "issue", issue.as_str()])
                }
                RowDisposition::Outside(file, test) => {
                    words.first() == Some(&"outside")
                        && words
                            .windows(2)
                            .any(|pair| pair == [file.as_str(), test.as_str()])
                }
            };
            if !same {
                return Err(format!(
                    "row `{}` is `{covered}` in the index, not as the manifest repeats it",
                    row.name
                ));
            }
        }
        if let Some(row) = index
            .keys()
            .find(|name| !self.rows.iter().any(|row| row.name == **name))
        {
            return Err(format!("index row `{row}` has no entry"));
        }
        Ok(())
    }

    fn state(&self, behaviour: &Behaviour, step: usize, features: &Features) -> State {
        if behaviour.step > step {
            State::NotDue
        } else if behaviour
            .features
            .iter()
            .all(|feature| features.offered.contains_key(feature))
        {
            State::Due
        } else {
            State::FeatureAbsent
        }
    }

    /// Every clause the manifest names.
    fn clauses(&self) -> BTreeSet<&str> {
        let behaviours = self
            .behaviours
            .iter()
            .flat_map(|behaviour| [Some(&behaviour.clause), behaviour.absence.as_ref()]);
        let features = self.features.values().map(|rule| rule.absent.as_ref());
        behaviours
            .chain(features)
            .flatten()
            .map(String::as_str)
            .collect()
    }
}

/// Each index row's text after its `:`, comments cut. The strict index check
/// has passed.
fn raw_index(text: &str) -> BTreeMap<&str, &str> {
    text.lines()
        .filter_map(|line| line.split('#').next()?.split_once(':'))
        .map(|(row, covered)| (row.trim(), covered.trim()))
        .collect()
}

// The runner.

/// The inputs of a run.
#[derive(Clone, Copy)]
pub struct RunInputs<'a> {
    pub release: &'a Release,
    pub pin: &'a Pin,
    pub linked: &'a Linked,
    pub claim: &'a Claim,
    pub features: &'a Features,
    pub manifest: Option<&'a [u8]>,
    /// The scenarios the runner plans an outcome line for:
    /// [`semantic_plan`], unless the runner is broken.
    pub plan: fn(&ValidatedSuite) -> Vec<String>,
}

/// What a run produced.
#[derive(Debug, Clone)]
pub enum Run {
    /// The pinned text holds no ledger contract, or the pin is no tagged
    /// release: nothing here applies to the run, which its released text
    /// alone judges. Nothing was checked, executed or credited.
    ReleasedText,
    /// A check from 1 to 7 ended the run before it executed anything.
    Refused(TargetError),
    /// The run accounted for every scenario. `errors` holds the failures of
    /// checks 8 to 10, the first being the run's.
    Complete {
        report: String,
        ledger: String,
        errors: Vec<TargetError>,
    },
}

/// The suite and the manifest, checked.
struct Prepared {
    suite: ValidatedSuite,
    manifest: Option<(Manifest, String)>,
    abi: [u32; 3],
}

/// One outcome line for each semantic layer scenario, in the suite's order,
/// and none for an ABI layer one.
pub fn semantic_plan(suite: &ValidatedSuite) -> Vec<String> {
    suite
        .scenarios()
        .iter()
        .filter(|entry| entry.layer() == Layer::Semantic)
        .map(|entry| entry.scenario().id.clone())
        .collect()
}

/// Checks 1 to 7, in their order.
fn prepare(inputs: &RunInputs<'_>) -> Result<Prepared, TargetError> {
    let RunInputs {
        release,
        pin,
        linked,
        claim,
        features,
        ..
    } = *inputs;
    // 1. The target.
    let mismatch = |detail: String| fail("pin-mismatch", detail);
    if (&linked.core_release, linked.protocol) != (&pin.core_release, pin.protocol) {
        return Err(mismatch(format!(
            "pinned core {} protocol {}, linked core {} protocol {}",
            pin.core_release, pin.protocol, linked.core_release, linked.protocol
        )));
    }
    let abi = release.declared_abi().map_err(mismatch)?;
    if linked.abi != abi {
        return Err(mismatch(format!(
            "ABI {:?} in use, {VERSION_SOURCE} declares {abi:?}",
            linked.abi
        )));
    }
    if !suite_runs_on(abi) {
        return Err(mismatch(format!(
            "ABI {abi:?} is outside the suite's range"
        )));
    }
    // 2. The suite's files and every validation source.
    let suite_file = |detail: String| fail("suite-file", detail);
    let hash = suite_hash(&SuiteSource {
        files: release.suite.clone(),
        header_text: String::new(),
        released_manifests: BTreeMap::new(),
    })
    .map_err(suite_file)?;
    if hash != pin.suite {
        return Err(suite_file(format!("suite {hash}, pinned {}", pin.suite)));
    }
    let sources = release.validation_sources();
    for path in sources.keys().chain(pin.sources.keys()) {
        let digest = release.sources.get(path).map(|bytes| sha256::hex(bytes));
        if digest.is_none() || digest.as_ref() != pin.sources.get(path) {
            return Err(fail(
                "source-pin",
                format!("{path}: {digest:?}, pinned {:?}", pin.sources.get(path)),
            ));
        }
    }
    // 3 and 4. Every file of both layers, and the index both ways.
    let source = release
        .suite_source()
        .map_err(|error| fail("source-pin", error))?;
    let suite = validate_suite_staged(&source).map_err(|(stage, error)| {
        fail(
            match stage {
                SuiteStage::File => "suite-file",
                SuiteStage::Parse => "parse",
                SuiteStage::Index => "index",
            },
            error,
        )
    })?;
    // 5. The manifest, which B0 alone may lack.
    let manifest = match (inputs.manifest, &pin.manifest) {
        (None, None) if claim.step == 0 => None,
        (None, _) => return Err(fail("manifest-missing", "no manifest")),
        (Some(bytes), pinned) => {
            let digest = sha256::hex(bytes);
            if Some(&digest) != pinned.as_ref() {
                return Err(fail(
                    "manifest-pin",
                    format!("manifest {digest}, pinned {pinned:?}"),
                ));
            }
            let entry = |error: String| fail("manifest-entry", error);
            let text = std::str::from_utf8(bytes).map_err(|e| entry(e.to_string()))?;
            let manifest = Manifest::parse(text).map_err(entry)?;
            manifest.check_layers(&suite).map_err(entry)?;
            let drift = |error: String| fail("manifest-drift", error);
            let index = release.suite_text("index.txt").map_err(drift)?;
            manifest.check_drift(pin, claim, index).map_err(drift)?;
            Some((manifest, digest))
        }
    };
    // 6. The features, from B1.
    if claim.step > 0
        && let Some((manifest, _)) = &manifest
    {
        check_provision(manifest, claim.step, features, abi)
            .map_err(|error| fail("feature-provision", error))?;
    }
    // 7. The planned outcome lines.
    check_plan(&(inputs.plan)(&suite), &suite)?;
    Ok(Prepared {
        suite,
        manifest,
        abi,
    })
}

/// Each offered feature is provisioned and on its ABI floor, each absent one
/// has a reason and a clause that still permits it.
fn check_provision(
    manifest: &Manifest,
    step: usize,
    features: &Features,
    abi: [u32; 3],
) -> Result<(), String> {
    for (feature, provisioning) in &features.offered {
        if provisioning.trim().is_empty() {
            return Err(format!("`{feature}` is offered and not provisioned"));
        }
        if !feature_runs_on(feature, abi) {
            return Err(format!("`{feature}` is offered below its ABI floor"));
        }
    }
    for (feature, reason) in &features.absent {
        if reason.trim().is_empty() {
            return Err(format!("`{feature}` is absent with no reason"));
        }
        let rule = &manifest.features[feature];
        if rule.ships.is_some_and(|ships| ships <= step) {
            return Err(format!(
                "`{feature}` is absent and the binding ships its surface at {}",
                STEPS[step]
            ));
        }
        if rule.absent.is_none() {
            return Err(format!("no clause permits the absence of `{feature}`"));
        }
    }
    Ok(())
}

fn check_plan(plan: &[String], suite: &ValidatedSuite) -> Result<(), TargetError> {
    let expected = semantic_plan(suite);
    if let Some(id) = plan.iter().find(|id| !expected.contains(id)) {
        return Err(fail(
            "layer",
            format!("an outcome line for `{id}`, which is no semantic layer scenario"),
        ));
    }
    if plan != expected {
        return Err(fail(
            "layer",
            "a semantic scenario has not exactly one outcome line",
        ));
    }
    Ok(())
}

/// The outcome a scenario has without being executed, in the order abi,
/// since, features; `None` when it must execute.
fn unexecuted(
    entry: &ValidatedScenario,
    step: usize,
    features: &Features,
    abi: [u32; 3],
) -> Option<SemanticOutcome> {
    let scenario = entry.scenario();
    if !runs(scenario.abi, (abi[0], abi[1])) {
        return Some(SemanticOutcome::Skipped);
    }
    if effective_semantic_since(scenario).is_some_and(|since| since > step) {
        return Some(SemanticOutcome::Later);
    }
    scenario
        .features
        .iter()
        .find(|feature| features.absent.contains_key(*feature))
        .map(|feature| SemanticOutcome::Unsupported(feature.clone()))
}

/// Runs a semantic target: checks 1 to 7, the semantic scenarios the step
/// requires through `execute`, then checks 9 and 10.
pub fn run_target(
    inputs: &RunInputs<'_>,
    mut execute: impl FnMut(&ValidatedScenario) -> SemanticOutcome,
) -> Run {
    match inputs.release.contract() {
        Ok(Contract::Held) if inputs.pin.is_tagged(inputs.release) => {}
        Ok(_) => return Run::ReleasedText,
        Err(error) => return Run::Refused(fail("suite-file", error)),
    }
    let prepared = match prepare(inputs) {
        Ok(prepared) => prepared,
        Err(error) => return Run::Refused(error),
    };
    let mut outcomes = BTreeMap::new();
    for entry in prepared.suite.scenarios() {
        if entry.layer() != Layer::Semantic {
            continue;
        }
        let outcome = match unexecuted(entry, inputs.claim.step, inputs.features, prepared.abi) {
            Some(outcome) => outcome,
            // Static validation executes nothing: check 9 refuses the run.
            None if inputs.claim.step == 0 => continue,
            None => execute(entry),
        };
        outcomes.insert(entry.scenario().id.clone(), outcome);
    }
    let (ledger, errors) = account(inputs, &prepared, &outcomes);
    let mut report = head(inputs);
    for id in semantic_plan(&prepared.suite) {
        if let Some(outcome) = outcomes.get(&id) {
            report.push_str(&format!("{id} {}\n", report_outcome(outcome)));
        }
    }
    Run::Complete {
        report,
        ledger,
        errors,
    }
}

/// The report's first two lines (FORMAT.md, Reporting).
fn head(inputs: &RunInputs<'_>) -> String {
    format!(
        "suite {} core {} protocol {}\n{}\n",
        inputs.pin.suite,
        inputs.pin.core_release,
        inputs.pin.protocol,
        inputs.features.step_line(STEPS[inputs.claim.step])
    )
}

fn report_outcome(outcome: &SemanticOutcome) -> String {
    match outcome {
        SemanticOutcome::Failed(reason) => format!("failed {}", quote(reason)),
        other => other.to_string(),
    }
}

/// Checks 8 to 10, and the ledger that records them.
fn account(
    inputs: &RunInputs<'_>,
    prepared: &Prepared,
    outcomes: &BTreeMap<String, SemanticOutcome>,
) -> (String, Vec<TargetError>) {
    let step = inputs.claim.step;
    let mut errors = Vec::new();
    // 8. Every executed scenario passed.
    let failed: Vec<&str> = outcomes
        .iter()
        .filter(|(_, outcome)| matches!(outcome, SemanticOutcome::Failed(_)))
        .map(|(id, _)| id.as_str())
        .collect();
    if !failed.is_empty() {
        errors.push(fail("failed", failed.join(" ")));
    }
    // 9. What the step needs of the run as a whole.
    let covered = |behaviour: &Behaviour| {
        !behaviour.scenarios.is_empty()
            && behaviour
                .scenarios
                .iter()
                .all(|id| outcomes.get(id) == Some(&SemanticOutcome::Passed))
    };
    let due: Vec<&Behaviour> = prepared
        .manifest
        .iter()
        .flat_map(|(manifest, _)| {
            manifest
                .behaviours
                .iter()
                .filter(|known| manifest.state(known, step, inputs.features) == State::Due)
        })
        .collect();
    if step == 0 {
        let unrun: Vec<String> = semantic_plan(&prepared.suite)
            .into_iter()
            .filter(|id| !outcomes.contains_key(id))
            .collect();
        if inputs.claim.as_pass {
            errors.push(fail("static-only", "static validation presented as a pass"));
        } else if let Some(behaviour) = due.first() {
            errors.push(fail(
                "static-only",
                format!("`{}` is due at B0", behaviour.id),
            ));
        } else if !unrun.is_empty() {
            errors.push(fail(
                "static-only",
                format!("needs execution at B0: {}", unrun.join(" ")),
            ));
        }
    } else {
        let executed = outcomes.values().any(|outcome| {
            matches!(
                outcome,
                SemanticOutcome::Passed | SemanticOutcome::Failed(_)
            )
        });
        if !executed {
            errors.push(fail("empty-step", "no semantic scenario was executed"));
        }
        let uncovered: Vec<&str> = due
            .iter()
            .filter(|behaviour| !covered(behaviour))
            .map(|behaviour| behaviour.id.as_str())
            .collect();
        if !uncovered.is_empty() {
            errors.push(fail("uncovered-obligation", uncovered.join(" ")));
        }
    }
    let mut ledger = render(inputs, prepared, outcomes, &covered);
    // 10. The totals, over the ledger as written.
    if let Err(error) = check_totals(&ledger) {
        errors.push(fail("totals", error));
    }
    for error in &errors {
        ledger.push_str(&format!("error {} {}\n", error.name, quote(&error.detail)));
    }
    (ledger, errors)
}

/// The ledger's lines but its errors (FORMAT.md, Proof ledger).
fn render(
    inputs: &RunInputs<'_>,
    prepared: &Prepared,
    outcomes: &BTreeMap<String, SemanticOutcome>,
    covered: &dyn Fn(&Behaviour) -> bool,
) -> String {
    let RunInputs {
        release,
        pin,
        claim,
        features,
        ..
    } = *inputs;
    let manifest = prepared.manifest.as_ref();
    let step = STEPS[claim.step];
    let mark = if claim.step == 0 {
        "static-validation"
    } else {
        "none"
    };
    let identity = manifest.map_or("absent".to_owned(), |(_, digest)| format!("1 {digest}"));
    let tag = pin.tag.as_deref().unwrap_or("none");
    let [major, minor, patch] = prepared.abi;
    let mut lines = vec![
        format!("{LEDGER_VERSION}step {step} mark {mark}"),
        format!(
            "suite {} core {} protocol {} manifest {identity}",
            pin.suite, pin.core_release, pin.protocol
        ),
        format!("release {tag} commit {}", pin.commit),
        format!(
            "binding {} revision {} platform {}",
            quote(&claim.binding),
            quote(&claim.revision),
            quote(&claim.platform)
        ),
        format!(
            "driver {} revision {} artifact {}",
            quote(&claim.driver.kind),
            quote(&claim.driver.revision),
            quote(&claim.driver.artifact)
        ),
    ];
    if let Some((manifest, _)) = manifest {
        lines.push(format!(
            "spec {} revision {}",
            quote(&manifest.spec),
            quote(&manifest.revision)
        ));
    }
    for (path, role) in release.validation_sources() {
        let digest = pin.sources.get(&path).map_or("none", String::as_str);
        let version = if role == "abi-version" {
            format!(" declares {major}.{minor}.{patch}")
        } else {
            String::new()
        };
        lines.push(format!(
            "source {role} {path} tag {tag} commit {} sha256 {digest}{version}",
            pin.commit
        ));
    }
    for feature in FEATURES {
        if let Some(provisioning) = features.offered.get(feature) {
            lines.push(format!("feature {feature} offered {}", quote(provisioning)));
        } else if let Some(reason) = features.absent.get(feature) {
            let clause = manifest
                .and_then(|(manifest, _)| manifest.features[feature].absent.as_deref())
                .map_or("none".to_owned(), quote);
            lines.push(format!(
                "feature {feature} absent {} clause {clause}",
                quote(reason)
            ));
        }
    }
    let mut counts = Counts::default();
    for entry in prepared.suite.scenarios() {
        let scenario = entry.scenario();
        let id = &scenario.id;
        counts.scenarios += 1;
        let (layer, account) = if entry.layer() == Layer::Abi {
            counts.outside += 1;
            let disposition = match manifest.map(|(manifest, _)| &manifest.scenarios[id]) {
                None => "disposition none".to_owned(),
                Some(Use::AbiOnly(reason)) => format!("abi-only {}", quote(reason)),
                Some(Use::Tied(ids) | Use::Covers(ids)) => format!("tied {}", ids.join(" ")),
            };
            ("abi", format!("outside-layer {disposition}"))
        } else {
            let outcome = outcomes.get(id);
            counts.count(outcome);
            let word = match outcome {
                None => "unreported".to_owned(),
                Some(SemanticOutcome::Failed(_)) => "reported failed".to_owned(),
                Some(other) => format!("reported {other}"),
            };
            ("semantic", word)
        };
        *counts.formats.entry((scenario.format, layer)).or_default() += 1;
        lines.push(format!(
            "scenario {id} format {} layer {layer} row {} {account}",
            scenario.format,
            quote(&scenario.covers)
        ));
    }
    if let Some((manifest, _)) = manifest {
        for row in &manifest.rows {
            counts.rows += 1;
            let disposition = match &row.disposition {
                RowDisposition::Scenarios(ids) => format!("scenarios {}", ids.len()),
                RowDisposition::Pending(issue) => format!("pending {issue}"),
                RowDisposition::Outside(file, test) => format!("outside {file} {test}"),
            };
            let reason = row
                .none
                .as_ref()
                .map_or(String::new(), |reason| format!(" none {}", quote(reason)));
            lines.push(format!(
                "row {} {disposition} behaviours {}{reason}",
                quote(&row.name),
                row.behaviours.len()
            ));
            for behaviour in manifest
                .behaviours
                .iter()
                .filter(|known| known.row == row.name)
            {
                counts.behaviours += 1;
                let list = |ids: &[String]| {
                    if ids.is_empty() {
                        "none".to_owned()
                    } else {
                        ids.join(" ")
                    }
                };
                let state = match manifest.state(behaviour, claim.step, features) {
                    State::NotDue => {
                        counts.not_due += 1;
                        "not-due"
                    }
                    State::FeatureAbsent => {
                        counts.feature_absent += 1;
                        "feature-absent"
                    }
                    State::Due if covered(behaviour) => {
                        counts.covered += 1;
                        "due covered"
                    }
                    State::Due => {
                        counts.uncovered += 1;
                        "due uncovered"
                    }
                };
                let expected = behaviour.uncovered.as_ref().map_or(String::new(), |why| {
                    format!(" expected-uncovered {}", quote(why))
                });
                lines.push(format!(
                    "behaviour {} step {} clause {} features {} scenarios {} state {state}{expected}",
                    behaviour.id,
                    STEPS[behaviour.step],
                    quote(&behaviour.clause),
                    list(&behaviour.features),
                    list(&behaviour.scenarios)
                ));
            }
        }
    }
    lines.push(counts.line());
    lines.join("\n") + "\n"
}

/// The ledger's totals.
#[derive(Default)]
struct Counts {
    scenarios: usize,
    formats: BTreeMap<(u8, &'static str), usize>,
    outside: usize,
    /// Passed, failed, skipped, unsupported and later.
    outcomes: [usize; 5],
    rows: usize,
    behaviours: usize,
    not_due: usize,
    feature_absent: usize,
    covered: usize,
    uncovered: usize,
}

/// The outcomes in the order of the totals.
const OUTCOMES: [&str; 5] = ["passed", "failed", "skipped", "unsupported", "later"];

impl Counts {
    fn count(&mut self, outcome: Option<&SemanticOutcome>) {
        let at = match outcome {
            Some(SemanticOutcome::Passed) => 0,
            Some(SemanticOutcome::Failed(_)) => 1,
            Some(SemanticOutcome::Skipped) => 2,
            Some(SemanticOutcome::Unsupported(_)) => 3,
            Some(SemanticOutcome::Later) => 4,
            None => return,
        };
        self.outcomes[at] += 1;
    }

    fn line(&self) -> String {
        let formats: String = self
            .formats
            .iter()
            .map(|((format, layer), count)| format!(" format-{format}-{layer} {count}"))
            .collect();
        let outcomes: String = OUTCOMES
            .iter()
            .zip(self.outcomes)
            .map(|(name, count)| format!(" {name} {count}"))
            .collect();
        format!(
            "totals scenarios {}{formats} reported {} outside-layer {}{outcomes} rows {} behaviours {} not-due {} feature-absent {} due {} covered {} uncovered {}",
            self.scenarios,
            self.outcomes.iter().sum::<usize>(),
            self.outside,
            self.rows,
            self.behaviours,
            self.not_due,
            self.feature_absent,
            self.covered + self.uncovered,
            self.covered,
            self.uncovered
        )
    }
}

/// Check 10, over a ledger's text: its scenario lines against its totals.
/// Reported plus outside the layer is the scenario count, and the outcomes
/// sum to reported.
///
/// # Errors
///
/// No totals line, or a total that differs.
pub fn check_totals(ledger: &str) -> Result<(), String> {
    let totals = ledger
        .lines()
        .find_map(|line| line.strip_prefix("totals "))
        .ok_or("no totals line")?;
    let words: Vec<&str> = totals.split(' ').collect();
    let total = |name: &str| -> Result<usize, String> {
        words
            .windows(2)
            .find(|pair| pair[0] == name)
            .and_then(|pair| pair[1].parse().ok())
            .ok_or_else(|| format!("no total `{name}`"))
    };
    // A row name is quoted, and may hold any word: only what follows it
    // says how a scenario is accounted for.
    let accounts: Vec<&str> = ledger
        .lines()
        .filter(|line| line.starts_with("scenario "))
        .filter_map(|line| line.split("\" ").nth(1))
        .collect();
    let counted = |prefix: &str| {
        accounts
            .iter()
            .filter(|entry| entry.starts_with(prefix))
            .count()
    };
    let (reported, outside) = (total("reported")?, total("outside-layer")?);
    if (counted("reported "), counted("outside-layer ")) != (reported, outside) {
        return Err(format!(
            "{} reported and {} outside the layer, the totals say {reported} and {outside}",
            counted("reported "),
            counted("outside-layer ")
        ));
    }
    if reported + outside != total("scenarios")? {
        return Err(format!(
            "{reported} reported and {outside} outside the layer of {} scenarios",
            total("scenarios")?
        ));
    }
    let mut sum = 0;
    for name in OUTCOMES {
        let count = total(name)?;
        if count != counted(&format!("reported {name}")) {
            return Err(format!(
                "{count} `{name}` in the totals, not in the entries"
            ));
        }
        sum += count;
    }
    if sum != reported {
        return Err(format!("the outcomes sum to {sum}, not {reported}"));
    }
    Ok(())
}

// The release gate.

/// The binding SPEC at the revision the manifest pins.
#[derive(Debug, Clone)]
pub struct BindingSpec {
    pub path: String,
    pub revision: String,
    pub text: String,
}

/// What the gate is given for one driver. An input that is missing is
/// `None`: a failure, never a check left out.
#[derive(Clone, Copy)]
pub struct GateInputs<'a> {
    pub pin: &'a Pin,
    pub claim: &'a Claim,
    /// The suite and the sources at the release's commit.
    pub release: Option<&'a Release>,
    pub manifest: Option<&'a [u8]>,
    pub spec: Option<&'a BindingSpec>,
    pub report: Option<&'a [u8]>,
    pub ledger: Option<&'a [u8]>,
}

/// What the gate concludes when nothing fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A B0 run its released text and the binding SPEC alone judge: no
    /// rule applied and no semantic credit.
    ReleasedText,
    /// A successful static validation: no conformance pass, no coverage.
    StaticValidation,
    /// Every behaviour due at the claimed step is covered.
    Covered,
}

/// Judges the semantic step claim of one driver's run.
///
/// # Errors
///
/// The first failure: `diagnostic-only` or `pin-source` for an identity that
/// supports no claim, `gate-input`, a run error the evidence shows again,
/// `evidence`, `report` or `ledger`.
pub fn gate(inputs: &GateInputs<'_>) -> Result<Verdict, TargetError> {
    let missing = |what: &str| fail("gate-input", format!("{what} is missing or unreadable"));
    let (pin, claim) = (inputs.pin, inputs.claim);
    let release = inputs.release.ok_or_else(|| missing("the suite"))?;
    // The identity first: nothing below applies to an unextended one.
    let contract = release
        .contract()
        .map_err(|error| fail("gate-input", error))?;
    let refused = if !pin.is_tagged(release) {
        Some(fail("pin-source", "not the tagged suite of a core release"))
    } else if contract == Contract::Unextended {
        Some(fail(
            "diagnostic-only",
            format!(
                "the FORMAT.md of core {} holds no ledger contract",
                pin.core_release
            ),
        ))
    } else {
        None
    };
    if let Some(error) = refused {
        return if claim.step == 0 {
            Ok(Verdict::ReleasedText)
        } else {
            Err(error)
        };
    }
    let text = |bytes: Option<&'_ [u8]>, what: &str| {
        bytes
            .filter(|bytes| bytes.len() <= MAX_EVIDENCE_BYTES)
            .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
            .ok_or_else(|| missing(what))
    };
    let ledger = text(inputs.ledger, "the ledger")?;
    let report = text(inputs.report, "the report")?;
    if inputs.manifest.is_none() && (claim.step > 0 || pin.manifest.is_some()) {
        return Err(missing("the manifest"));
    }
    let first = ledger.lines().next().unwrap_or_default();
    if !first.starts_with(LEDGER_VERSION) {
        return Err(fail(
            "gate-input",
            format!("unknown ledger version: `{first}`"),
        ));
    }
    if claim.step > 0 && first.ends_with(" mark static-validation") {
        return Err(fail(
            "static-only",
            "static validation supports no step claim",
        ));
    }
    // Checks 1 to 7 again, over the pinned files.
    let features = ledger_features(&ledger).map_err(|error| fail("ledger", error))?;
    let linked = Linked {
        core_release: pin.core_release.clone(),
        protocol: pin.protocol,
        abi: release
            .declared_abi()
            .map_err(|error| fail("pin-mismatch", error))?,
    };
    let run = RunInputs {
        release,
        pin,
        linked: &linked,
        claim,
        features: &features,
        manifest: inputs.manifest,
        plan: semantic_plan,
    };
    let prepared = prepare(&run)?;
    if let Some((manifest, _)) = &prepared.manifest {
        let spec = inputs.spec.ok_or_else(|| missing("the binding SPEC"))?;
        check_evidence(manifest, spec, release).map_err(|error| fail("evidence", error))?;
    }
    // The report, line by line, then the ledger it must agree with.
    let outcomes = read_report(&report, &run, &prepared)?;
    let (derived, errors) = account(&run, &prepared, &outcomes);
    if derived != ledger {
        // A ledger that contradicts itself fails check 10; any other
        // difference is the ledger's.
        check_totals(&ledger).map_err(|error| fail("totals", error))?;
        let at = derived
            .lines()
            .zip(ledger.lines())
            .position(|(derived, given)| derived != given)
            .unwrap_or_else(|| derived.lines().count().min(ledger.lines().count()));
        return Err(fail(
            "ledger",
            format!(
                "ledger:{}: `{}`, derived `{}`",
                at + 1,
                ledger.lines().nth(at).unwrap_or("the end"),
                derived.lines().nth(at).unwrap_or("the end")
            ),
        ));
    }
    match errors.into_iter().next() {
        Some(error) => Err(error),
        None if claim.step == 0 => Ok(Verdict::StaticValidation),
        None => Ok(Verdict::Covered),
    }
}

/// Judges a step claim that needs a run per driver, such as a released and
/// a nightly one: a complete report and ledger of its own for each, over the
/// same suite, manifest, binding build and core.
///
/// # Errors
///
/// `driver-matrix` for a driver with no run or two, one driver (revision and
/// artifact) under two kinds, or runs that differ in more than the driver;
/// else the first error of [`gate`].
pub fn gate_drivers(required: &[&str], runs: &[GateInputs<'_>]) -> Result<Verdict, TargetError> {
    let matrix = |detail: String| fail("driver-matrix", detail);
    let kinds: Vec<&str> = runs
        .iter()
        .map(|run| run.claim.driver.kind.as_str())
        .collect();
    if kinds.len() != required.len()
        || required
            .iter()
            .any(|kind| kinds.iter().filter(|known| *known == kind).count() != 1)
    {
        return Err(matrix(format!("runs for {kinds:?}, required {required:?}")));
    }
    let shared = |run: &GateInputs<'_>| {
        let mut claim = run.claim.clone();
        claim.driver = Driver {
            kind: String::new(),
            revision: String::new(),
            artifact: String::new(),
        };
        let pin = run.pin;
        (
            claim,
            (
                pin.tag.clone(),
                pin.commit.clone(),
                pin.core_release.clone(),
            ),
            (pin.protocol, pin.suite.clone(), pin.manifest.clone()),
            pin.sources.clone(),
        )
    };
    let mut verdict = Err(matrix("no driver is required".to_owned()));
    for (at, run) in runs.iter().enumerate() {
        let driver = &run.claim.driver;
        let revision = &driver.revision;
        let is_revision = !revision.is_empty() && revision.bytes().all(|b| b.is_ascii_graphic());
        if !is_revision || !is_hex(&driver.artifact, 64) {
            return Err(matrix(format!("{driver:?} is not identified")));
        }
        // Not the digest alone: two revisions may build the same bytes. A
        // revision has no one spelling to demand, so its case tells no two
        // apart.
        if runs[..at].iter().any(|other| {
            let other = &other.claim.driver;
            other.revision.eq_ignore_ascii_case(revision) && other.artifact == driver.artifact
        }) {
            return Err(matrix(format!("{driver:?} is another kind's driver too")));
        }
        if shared(run) != shared(&runs[0]) {
            return Err(matrix(
                "the runs differ in more than their driver".to_owned(),
            ));
        }
        verdict = Ok(gate(run)?);
    }
    verdict
}

/// The features a ledger declares, which its other lines do not give.
fn ledger_features(ledger: &str) -> Result<Features, String> {
    let (mut offered, mut absent) = (BTreeMap::new(), BTreeMap::new());
    for line in ledger.lines().filter(|line| line.starts_with("feature ")) {
        let tokens = try_tokens(line, "ledger")?;
        let words: Vec<&str> = tokens.iter().map(String::as_str).collect();
        let (list, name, text) = match words.as_slice() {
            ["feature", name, "offered", text] => (&mut offered, name, text),
            ["feature", name, "absent", text, "clause", _] => (&mut absent, name, text),
            _ => return Err(format!("`{line}` is no feature line")),
        };
        if list.insert((*name).to_owned(), unquote(text)?).is_some() {
            return Err(format!("`{name}` given twice"));
        }
    }
    Features::new(offered, absent)
}

/// Each named clause exists in the SPEC at the pinned revision, and each
/// named test in the release's source. No result is taken from either.
fn check_evidence(
    manifest: &Manifest,
    spec: &BindingSpec,
    release: &Release,
) -> Result<(), String> {
    if (&spec.path, &spec.revision) != (&manifest.spec, &manifest.revision) {
        return Err(format!(
            "the SPEC is {} at {}, the manifest pins {} at {}",
            spec.path, spec.revision, manifest.spec, manifest.revision
        ));
    }
    for clause in manifest.clauses() {
        if !clause_exists(&spec.text, clause) {
            return Err(format!("the SPEC has no clause `{clause}`"));
        }
    }
    for row in &manifest.rows {
        if let RowDisposition::Outside(file, test) = &row.disposition {
            let text = release.text(&format!("{FFI}{file}"))?;
            if !test_exists(text, test) {
                return Err(format!("{file} has no test `{test}`"));
            }
        }
    }
    Ok(())
}

/// A clause is the first cell of a table row, or `section N`, a heading's
/// number.
fn clause_exists(spec: &str, clause: &str) -> bool {
    spec.lines().any(|line| {
        if let Some(number) = clause.strip_prefix("section ") {
            return line
                .strip_prefix("## ")
                .is_some_and(|heading| heading.starts_with(&format!("{number}. ")));
        }
        line.strip_prefix('|')
            .and_then(|row| row.split('|').next())
            .is_some_and(|cell| cell.trim() == clause)
    })
}

/// Whether `text` defines the `#[test]` function `name`.
fn test_exists(text: &str, name: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let signature = format!("fn {name}(");
    lines.iter().enumerate().any(|(at, line)| {
        line.starts_with(&signature)
            && lines[..at]
                .iter()
                .rev()
                .take_while(|above| !above.is_empty() && **above != "}")
                .any(|above| *above == "#[test]")
    })
}

/// The report's outcomes: its two first lines as pinned, then one line for
/// each semantic scenario in the suite's order, each an outcome the pinned
/// files allow.
fn read_report(
    report: &str,
    inputs: &RunInputs<'_>,
    prepared: &Prepared,
) -> Result<BTreeMap<String, SemanticOutcome>, TargetError> {
    let bad = |detail: String| fail("report", detail);
    let lines = report.strip_prefix(&head(inputs)).ok_or_else(|| {
        bad("its first two lines are not the pinned identity and step".to_owned())
    })?;
    if lines.contains('\r') || !(lines.is_empty() || lines.ends_with('\n')) {
        return Err(bad("a line does not end with one line feed".to_owned()));
    }
    let mut plan = Vec::new();
    let mut outcomes = BTreeMap::new();
    for line in lines.lines() {
        let tokens = try_tokens(line, "report").map_err(bad)?;
        let words: Vec<&str> = tokens.iter().map(String::as_str).collect();
        let (id, outcome) = match words.as_slice() {
            [id, "passed"] => (id, SemanticOutcome::Passed),
            [id, "skipped"] => (id, SemanticOutcome::Skipped),
            [id, "later"] => (id, SemanticOutcome::Later),
            [id, "unsupported", feature] => {
                (id, SemanticOutcome::Unsupported((*feature).to_owned()))
            }
            [id, "failed", reason] => (id, SemanticOutcome::Failed(unquote(reason).map_err(bad)?)),
            _ => return Err(bad(format!("`{line}` is no outcome line"))),
        };
        // One form only: what the runner writes, with no comment or spacing.
        if line != format!("{id} {}", report_outcome(&outcome)) {
            return Err(bad(format!("`{line}` is not written as an outcome line")));
        }
        plan.push((*id).to_owned());
        outcomes.insert((*id).to_owned(), outcome);
    }
    let unrun = |id: &String| inputs.claim.step == 0 && !plan.contains(id);
    let expected: Vec<String> = semantic_plan(&prepared.suite)
        .into_iter()
        .filter(|id| !unrun(id))
        .collect();
    if plan != expected {
        check_plan(&plan, &prepared.suite)?;
        return Err(bad("its scenarios are not the suite's".to_owned()));
    }
    for entry in prepared.suite.scenarios() {
        let id = &entry.scenario().id;
        let Some(given) = outcomes.get(id) else {
            continue;
        };
        let executed = matches!(given, SemanticOutcome::Passed | SemanticOutcome::Failed(_));
        let allowed = match unexecuted(entry, inputs.claim.step, inputs.features, prepared.abi) {
            Some(only) => *given == only,
            None => executed && inputs.claim.step > 0,
        };
        if !allowed {
            return Err(bad(format!("`{id} {given}` is not an outcome of this run")));
        }
    }
    Ok(outcomes)
}
