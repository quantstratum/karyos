// SPDX-License-Identifier: Apache-2.0

//! Test-only reference semantic selection and accountancy harness for
//! `conformance/` (core #1475, stage 1 local candidate; `FORMAT.md`,
//! Layers, Semantic target, Reporting, Index; ADR-0073).
//!
//! This module does not alter the ABI reference runner in `conformance.rs`,
//! does not publish or adopt a cross-project manifest contract, and adds no
//! `unsafe` code or dependencies. Its manifest classes a whole index row,
//! which ADR-0139 rule 6 does not allow a binding's: that contract is in
//! `semantic_target.rs`, over the validation and selection here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use crate::{
    Expected, FEATURES, FORMATS, Layer, MAX_FILE_BYTES, MAX_SCENARIOS, STEPS, Scenario, Value,
    acquire_scenario_execution_guard, bind_step_arguments, check_index, check_step_results,
    feature_runs_on, parse_index, provision_local_semantic_variables, run_semantic_op_step, runs,
    suite_identity, suite_runs_on, try_parse_text,
};

use super::{handler::Fault, semantic};

/// A C ABI call's closed static signature for validating ABI-layer (`call`)
/// scenarios before any semantic filtering or execution (`FORMAT.md`, Calls).
struct AbiCallSpec {
    name: &'static str,
    returns_status: bool,
    required: &'static [&'static str],
    allowed: &'static [&'static str],
    null_only: &'static [&'static str],
    message_arg: bool,
    results: &'static [&'static str],
}

impl AbiCallSpec {
    const fn with_null_only(mut self, null_only: &'static [&'static str]) -> Self {
        self.null_only = null_only;
        self
    }

    const fn with_message_arg(mut self) -> Self {
        self.message_arg = true;
        self
    }
}

const fn abi_call(
    name: &'static str,
    returns_status: bool,
    required: &'static [&'static str],
    allowed: &'static [&'static str],
    results: &'static [&'static str],
) -> AbiCallSpec {
    AbiCallSpec {
        name,
        returns_status,
        required,
        allowed,
        null_only: &[],
        message_arg: false,
        results,
    }
}

const ACCEPTED_RESULTS: &[&str] = &["lane", "position", "tail"];
const PUBLICATION_DETAIL_RESULTS: &[&str] = &[
    "publication",
    "detail_written",
    "code",
    "value",
    "detail_tail",
];
const CLUSTER_SEND_RESULTS: &[&str] = &[
    "to",
    "epoch",
    "sequence",
    "attempt",
    "lowest_unanswered",
    "code",
    "value",
    "tail",
];
const CLUSTER_POLL_RESULTS: &[&str] = &[
    "delivered",
    "kinds",
    "statuses",
    "sequence",
    "value",
    "generation",
    "to",
    "attempt",
    "reply",
    "identity",
    "reentered",
];

/// Semantic-layer ops that require exactly one of `payload` or `length`
/// (`FORMAT.md`, Ops).
const SEMANTIC_MESSAGE_OPS: &[&str] = &[
    "publication.offer",
    "publication.offer_at",
    "publication.offer_repeated",
    "publication.publish_claimed",
];

/// Closed vocabulary of C ABI calls accepted by `conformance.rs` (`call` and
/// `cluster_call`; `FORMAT.md`, Calls). Every ABI-layer scenario is checked
/// against this table statically, even when excluded from semantic execution.
const ABI_CALLS: &[AbiCallSpec] = &[
    abi_call(
        "karyos_abi_version",
        true,
        &[],
        &["major", "minor", "patch"],
        &["major", "minor", "patch"],
    )
    .with_null_only(&["major", "minor", "patch"]),
    abi_call(
        "karyos_status_message",
        false,
        &["status"],
        &["status"],
        &["text"],
    ),
    abi_call(
        "karyos_driver_create",
        true,
        &[],
        &["size", "reserved"],
        &["driver"],
    ),
    abi_call(
        "karyos_driver_start",
        true,
        &["driver"],
        &["driver", "idle_strategy", "idle_sleep_ns"],
        &[],
    ),
    abi_call(
        "karyos_driver_startup_complete",
        true,
        &["driver"],
        &["driver"],
        &["complete"],
    ),
    abi_call(
        "karyos_driver_readiness",
        true,
        &["driver"],
        &["driver", "size"],
        &["state", "reason", "reserved", "tail"],
    ),
    abi_call("karyos_driver_stop", true, &["driver"], &["driver"], &[]),
    abi_call(
        "karyos_driver_add_stream",
        true,
        &["driver", "stream_id"],
        &[
            "driver",
            "stream_id",
            "allow_unconnected",
            "schedule_capacity",
            "conflation_keys",
            "conflation_value_capacity",
            "conflation_journal_capacity",
            "publication_mode",
            "publishers",
            "size",
        ],
        &[],
    ),
    abi_call("karyos_client_connect", true, &["size"], &["size"], &[]),
    abi_call(
        "karyos_client_add_publication",
        true,
        &["client", "stream_id"],
        &["client", "stream_id", "uri", "detail_size"],
        PUBLICATION_DETAIL_RESULTS,
    ),
    abi_call(
        "karyos_client_add_concurrent_publication",
        true,
        &["client", "stream_id"],
        &["client", "stream_id", "uri", "detail_size"],
        PUBLICATION_DETAIL_RESULTS,
    ),
    abi_call(
        "karyos_publication_offer",
        true,
        &["publication"],
        &["publication", "lane", "payload", "length", "accepted_size"],
        ACCEPTED_RESULTS,
    )
    .with_message_arg(),
    abi_call(
        "karyos_publication_offer_with",
        true,
        &["publication"],
        &[
            "publication",
            "lane",
            "payload",
            "length",
            "size",
            "reserved",
            "reserved_value",
            "accepted_size",
        ],
        ACCEPTED_RESULTS,
    )
    .with_message_arg(),
    abi_call(
        "karyos_publication_offer_at",
        true,
        &["publication", "tx_time"],
        &[
            "publication",
            "lane",
            "payload",
            "length",
            "tx_time",
            "accepted_size",
        ],
        ACCEPTED_RESULTS,
    )
    .with_message_arg(),
    abi_call("karyos_clock_now", true, &["domain"], &["domain"], &["now"]),
    abi_call(
        "karyos_publication_claim",
        true,
        &["publication", "length"],
        &["publication", "lane", "length"],
        &["claim"],
    ),
    abi_call(
        "karyos_claim_commit",
        true,
        &["claim"],
        &["claim", "accepted_size"],
        ACCEPTED_RESULTS,
    ),
    abi_call("karyos_claim_abort", true, &["claim"], &["claim"], &[]),
    abi_call(
        "karyos_client_add_publication_with_roles",
        true,
        &["client", "stream_id"],
        &[
            "client",
            "stream_id",
            "uri",
            "strategy",
            "tagged_group",
            "required",
            "required_count",
            "required_fill",
            "tags",
            "tag_count",
            "detail_size",
        ],
        &["publication", "code", "value"],
    ),
    abi_call(
        "karyos_client_add_subscription_as",
        true,
        &["client", "stream_id"],
        &[
            "client",
            "stream_id",
            "uri",
            "receiver_id",
            "group_tag",
            "rejoin",
            "archive",
        ],
        &["subscription"],
    ),
    abi_call(
        "karyos_client_add_subscription_with",
        true,
        &["client", "stream_id"],
        &[
            "client",
            "stream_id",
            "uri",
            "size",
            "role",
            "rejoin",
            "reserved",
            "archive",
            "archive_client_id",
            "replay_stream_id",
            "secondary",
            "lanes",
            "reserved1",
        ],
        &["subscription"],
    ),
    abi_call(
        "karyos_subscription_close",
        true,
        &["subscription"],
        &["subscription"],
        &[],
    ),
    abi_call(
        "karyos_publication_network_admission",
        true,
        &["publication"],
        &["publication", "admission"],
        &["admission"],
    )
    .with_null_only(&["admission"]),
    abi_call(
        "karyos_publication_close",
        true,
        &["publication"],
        &["publication"],
        &[],
    ),
    abi_call(
        "karyos_driver_connect",
        true,
        &["driver"],
        &["driver"],
        &["client"],
    ),
    abi_call(
        "karyos_driver_do_work",
        true,
        &["driver"],
        &["driver"],
        &["work"],
    ),
    abi_call(
        "karyos_driver_subscribe_conflated",
        true,
        &["driver", "stream_id"],
        &["driver", "stream_id"],
        &["conflated"],
    ),
    abi_call(
        "karyos_conflated_poll",
        true,
        &["conflated"],
        &["conflated", "key_budget"],
        &["delivered"],
    ),
    abi_call(
        "karyos_client_add_conflated_subscription",
        true,
        &["client", "stream_id"],
        &["client", "stream_id", "uri"],
        &["conflated"],
    ),
    abi_call(
        "karyos_conflated_close",
        true,
        &["conflated"],
        &["conflated"],
        &[],
    ),
    abi_call(
        "karyos_archive_connect",
        true,
        &["client"],
        &[
            "client",
            "requests",
            "responses",
            "client_id",
            "reserved",
            "deadline_ns",
            "size",
        ],
        &["archive"],
    ),
    abi_call(
        "karyos_archive_list",
        true,
        &["archive"],
        &["archive", "after_id", "limit"],
        &["delivered"],
    ),
    abi_call(
        "karyos_archive_close",
        true,
        &["archive"],
        &["archive"],
        &[],
    ),
    abi_call(
        "karyos_subscription_poll",
        true,
        &["subscription"],
        &["subscription", "limit", "handler"],
        &["delivered", "last", "reentered"],
    ),
    abi_call(
        "karyos_publication_poll_outcomes",
        true,
        &["publication"],
        &["publication", "lane", "limit"],
        &["delivered"],
    ),
    abi_call("karyos_driver_close", true, &["driver"], &["driver"], &[]),
    abi_call(
        "karyos_client_poll",
        true,
        &["client"],
        &["client"],
        &["served"],
    ),
    abi_call("karyos_client_close", true, &["client"], &["client"], &[]),
    abi_call(
        "karyos_cluster_client_open",
        true,
        &[],
        &[
            "client_id",
            "leader",
            "primary",
            "standby",
            "size",
            "reserved",
        ],
        &["cluster"],
    ),
    abi_call(
        "karyos_cluster_client_close",
        true,
        &["cluster"],
        &["cluster"],
        &[],
    ),
    abi_call(
        "karyos_cluster_client_registered",
        true,
        &["cluster"],
        &[
            "cluster",
            "epoch",
            "sessions",
            "window",
            "response_bytes",
            "ttl_ns",
            "size",
            "identity",
            "generation",
        ],
        &[],
    ),
    abi_call(
        "karyos_cluster_client_submit",
        true,
        &["cluster"],
        &["cluster", "size"],
        CLUSTER_SEND_RESULTS,
    ),
    abi_call(
        "karyos_cluster_client_retry",
        true,
        &["cluster"],
        &["cluster", "sequence"],
        CLUSTER_SEND_RESULTS,
    ),
    abi_call(
        "karyos_cluster_client_replied",
        true,
        &["cluster"],
        &[
            "cluster",
            "epoch",
            "sequence",
            "attempt",
            "identity",
            "generation",
            "reply",
            "value",
        ],
        &[],
    ),
    abi_call(
        "karyos_cluster_client_leader_changed",
        true,
        &["cluster"],
        &["cluster", "leader", "identity", "generation"],
        &[],
    ),
    abi_call(
        "karyos_cluster_client_timed_out",
        true,
        &["cluster"],
        &["cluster", "epoch", "sequence", "attempt"],
        &[],
    ),
    abi_call(
        "karyos_cluster_client_poll",
        true,
        &["cluster"],
        &["cluster", "limit", "handler"],
        CLUSTER_POLL_RESULTS,
    ),
    abi_call(
        "karyos_cluster_client_generation",
        true,
        &["cluster"],
        &["cluster"],
        &["generation"],
    ),
];

/// An in-memory snapshot of a conformance suite, header, and released ABI
/// manifests, so both the real 78-case suite on disk and mutated negative
/// control fixtures pass through the exact same static validator.
#[derive(Debug, Clone)]
pub struct SuiteSource {
    /// Sorted `(relative_path, bytes)` entries under `conformance/`:
    /// `FORMAT.md`, `index.txt`, and `scenarios/*`.
    pub files: Vec<(String, Vec<u8>)>,
    /// Contents of `include/karyos.h`.
    pub header_text: String,
    /// Released ABI manifests keyed by `MAJOR.MINOR.PATCH`.
    pub released_manifests: BTreeMap<String, String>,
}

impl SuiteSource {
    /// Loads the real suite, C header, and released ABI manifests from
    /// `karyos-ffi`'s crate root.
    pub fn load_from_crate_root(crate_root: &Path) -> Result<Self, String> {
        let base = crate_root.join("conformance");
        let mut files = vec![
            (
                "FORMAT.md".to_owned(),
                std::fs::read(base.join("FORMAT.md"))
                    .map_err(|error| format!("read FORMAT.md: {error}"))?,
            ),
            (
                "index.txt".to_owned(),
                std::fs::read(base.join("index.txt"))
                    .map_err(|error| format!("read index.txt: {error}"))?,
            ),
        ];
        let scenarios_dir = base.join("scenarios");
        let entries = std::fs::read_dir(&scenarios_dir)
            .map_err(|error| format!("read {}: {error}", scenarios_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("read scenarios entry: {error}"))?;
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("non-UTF-8 scenario filename: {}", path.display()))?
                .to_owned();
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            files.push((format!("scenarios/{name}"), bytes));
        }
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let header_text = std::fs::read_to_string(crate_root.join("include/karyos.h"))
            .map_err(|error| format!("read include/karyos.h: {error}"))?;

        let mut released_manifests = BTreeMap::new();
        let released_dir = crate_root.join("abi/released");
        if released_dir.exists() {
            let entries = std::fs::read_dir(&released_dir)
                .map_err(|error| format!("read {}: {error}", released_dir.display()))?;
            for entry in entries {
                let entry = entry.map_err(|error| format!("read released entry: {error}"))?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("txt") {
                    continue;
                }
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| format!("non-UTF-8 released filename: {}", path.display()))?
                    .to_owned();
                let text = std::fs::read_to_string(&path)
                    .map_err(|error| format!("read {}: {error}", path.display()))?;
                released_manifests.insert(stem, text);
            }
        }

        Ok(Self {
            files,
            header_text,
            released_manifests,
        })
    }

    /// Replaces the bytes of a file in `files` by relative path (for
    /// negative control fixtures).
    pub fn replace_file(&mut self, relative_path: &str, bytes: Vec<u8>) -> Result<(), String> {
        let entry = self
            .files
            .iter_mut()
            .find(|(path, _)| path == relative_path)
            .ok_or_else(|| format!("suite has no file `{relative_path}`"))?;
        entry.1 = bytes;
        Ok(())
    }

    /// Removes a file from `files` by relative path (for negative controls).
    pub fn remove_file(&mut self, relative_path: &str) -> Result<(), String> {
        let before = self.files.len();
        self.files.retain(|(path, _)| path != relative_path);
        if self.files.len() == before {
            return Err(format!("suite has no file `{relative_path}`"));
        }
        Ok(())
    }
}

/// Structural kind of a row in `index.txt`, derived from the raw `index.txt`
/// and preserved alongside the strict existing index mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexRowKind {
    /// Row is marked `outside <reason>` in `index.txt`.
    Outside,
    /// Row is marked `pending issue <N> <reason>` in `index.txt`.
    Pending,
    /// Row lists one or more scenario ids.
    Scenarios(Vec<String>),
}

/// A scenario's validated metadata and parsed AST, with its layer derived
/// strictly from its parsed steps (never from its filename or id).
///
/// Fields are private so callers cannot mutate validated state or forge index
/// row mappings without re-validating a [`SuiteSource`].
#[derive(Debug, Clone)]
pub struct ValidatedScenario {
    scenario: Scenario,
    layer: Layer,
    /// The `index.txt` row(s) that list this scenario id (strict 1-to-1 under
    /// `check_index`).
    index_rows: Vec<String>,
}

impl ValidatedScenario {
    pub fn scenario(&self) -> &Scenario {
        &self.scenario
    }

    pub fn layer(&self) -> Layer {
        self.layer
    }

    pub fn index_rows(&self) -> &[String] {
        &self.index_rows
    }
}

/// An opaque, read-only statically validated conformance suite. All files,
/// closed vocabularies, released and ABI header constraints, hashes, and index
/// mappings have been verified before any filtering or execution occurs.
///
/// Fields are private so mutable copies cannot retain a stale `suite_identity`
/// or bypass static validation.
#[derive(Debug, Clone)]
pub struct ValidatedSuite {
    suite_identity: String,
    header_sha256: String,
    statuses: BTreeMap<String, i32>,
    index_rows: BTreeSet<String>,
    index_row_kinds: BTreeMap<String, IndexRowKind>,
    scenarios: Vec<ValidatedScenario>,
}

impl ValidatedSuite {
    pub fn suite_identity(&self) -> &str {
        &self.suite_identity
    }

    pub fn header_sha256(&self) -> &str {
        &self.header_sha256
    }

    pub fn statuses(&self) -> &BTreeMap<String, i32> {
        &self.statuses
    }

    pub fn index_rows(&self) -> &BTreeSet<String> {
        &self.index_rows
    }

    pub fn scenarios(&self) -> &[ValidatedScenario] {
        &self.scenarios
    }
}

/// Derives a scenario's layer strictly from its parsed steps (never from its
/// filename or id). Format 1 scenarios must consist solely of `call` steps;
/// format 2 scenarios must be uniformly `call` or uniformly `op`.
pub fn derive_layer_from_steps(scenario: &Scenario) -> Result<Layer, String> {
    let first = scenario
        .steps
        .first()
        .ok_or_else(|| format!("{}: scenario has no steps", scenario.id))?;
    if scenario.format == 1 && first.layer != Layer::Abi {
        return Err(format!(
            "{}: format 1 scenario must contain only `call` steps",
            scenario.id
        ));
    }
    for step in &scenario.steps {
        if step.layer != first.layer {
            return Err(format!(
                "{}:{}: mixed `call` and `op` steps in one scenario",
                scenario.id, step.line
            ));
        }
        if scenario.format == 1 && step.layer != Layer::Abi {
            return Err(format!(
                "{}:{}: format 1 scenario contains non-ABI step",
                scenario.id, step.line
            ));
        }
    }
    Ok(first.layer)
}

/// Validates that `rel_path` under `scenarios/` is a direct single-segment
/// `.kcs` filename with no nesting, path traversal, or path separators.
fn validate_scenario_path(rel_path: &str) -> Result<(), String> {
    let Some(filename) = rel_path.strip_prefix("scenarios/") else {
        return Err(format!("{rel_path}: expected path under `scenarios/`"));
    };
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        return Err(format!(
            "{rel_path}: nested or traversal scenario path is not allowed"
        ));
    }
    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(format!(
                "{rel_path}: nested or traversal scenario path is not allowed"
            ));
        }
    }
    if !filename.ends_with(".kcs") || filename == ".kcs" {
        return Err(format!("{rel_path}: scenarios must end in .kcs"));
    }
    Ok(())
}

/// Parses each `index.txt` row's structural kind (`Outside`, `Pending`, or
/// `Scenarios`) consistently with `parse_index`.
fn parse_index_row_kinds(
    index_text: &str,
    index: &BTreeMap<String, Option<Vec<String>>>,
) -> Result<BTreeMap<String, IndexRowKind>, String> {
    let mut kinds = BTreeMap::new();
    for (number, line) in index_text.lines().enumerate() {
        let at = number + 1;
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let (row, covered) = line
            .split_once(':')
            .ok_or_else(|| format!("index.txt:{at}: no `:`"))?;
        let (row, covered) = (row.trim(), covered.trim());
        let kind = match index.get(row) {
            Some(Some(ids)) => {
                let mut seen_in_row = BTreeSet::new();
                for id in ids {
                    if !seen_in_row.insert(id.as_str()) {
                        return Err(format!(
                            "index.txt:{at}: row `{row}` lists duplicate scenario id `{id}`"
                        ));
                    }
                }
                IndexRowKind::Scenarios(ids.clone())
            }
            Some(None) => match covered.split_whitespace().next() {
                Some("outside") => IndexRowKind::Outside,
                Some("pending") => IndexRowKind::Pending,
                other => {
                    return Err(format!(
                        "index.txt:{at}: unexpected empty-id row kind `{other:?}`"
                    ));
                }
            },
            None => {
                return Err(format!(
                    "index.txt:{at}: row `{row}` missing from parsed index"
                ));
            }
        };
        kinds.insert(row.to_owned(), kind);
    }
    if kinds.len() != index.len() {
        return Err(format!(
            "index row kind count {} differs from parsed index count {}",
            kinds.len(),
            index.len()
        ));
    }
    Ok(kinds)
}

/// Statically validates an entire `SuiteSource` before any filtering or
/// execution: the suite's paths, every scenario as the parser and
/// [`validate_scenario_statically`] check it, including the ABI-layer `call`
/// scenarios a semantic runner excludes from execution, and the index. What
/// only a run can tell (a variable's value, a result) is not checked, nor is the
/// width of an `op`'s integers or their type.
pub fn validate_suite(source: &SuiteSource) -> Result<ValidatedSuite, String> {
    validate_suite_staged(source).map_err(|(_, error)| error)
}

/// The check a suite fails, in the order FORMAT.md, Semantic target ledger
/// runs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteStage {
    /// The file set, its bounds and the format marker.
    File,
    /// Every scenario, of both formats and layers, and the header's
    /// status names.
    Parse,
    /// The ids and the index, both ways.
    Index,
}

/// A suite's `FORMAT.md`, `index.txt` and scenario files.
struct SuiteFiles<'a> {
    index: &'a str,
    scenarios: Vec<(&'a str, &'a [u8])>,
}

/// The file set, its bounds and the format marker, before any scenario is
/// parsed.
fn suite_files_of(files: &[(String, Vec<u8>)]) -> Result<SuiteFiles<'_>, String> {
    // Check for duplicate paths in the suite snapshot.
    for pair in files.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(format!("duplicate suite file path `{}`", pair[0].0));
        }
    }

    // Validate every path in the suite snapshot: only `FORMAT.md`, `index.txt`,
    // and direct `scenarios/<name>.kcs` files are permitted.
    let mut format_bytes: Option<&[u8]> = None;
    let mut index_bytes: Option<&[u8]> = None;
    let mut scenario_entries: Vec<(&str, &[u8])> = Vec::new();
    for (path, bytes) in files {
        match path.as_str() {
            "FORMAT.md" => format_bytes = Some(bytes.as_slice()),
            "index.txt" => index_bytes = Some(bytes.as_slice()),
            rel if rel.starts_with("scenarios/") => {
                validate_scenario_path(rel)?;
                if bytes.len() > MAX_FILE_BYTES {
                    return Err(format!("{rel}: over {MAX_FILE_BYTES} bytes"));
                }
                scenario_entries.push((rel, bytes.as_slice()));
            }
            other => {
                return Err(format!(
                    "unsupported top-level suite file `{other}` (only `FORMAT.md`, `index.txt`, and `scenarios/<name>.kcs` are allowed)"
                ));
            }
        }
    }

    let format_bytes = format_bytes.ok_or_else(|| "suite is missing FORMAT.md".to_owned())?;
    let format_text =
        std::str::from_utf8(format_bytes).map_err(|e| format!("FORMAT.md is not UTF-8: {e}"))?;
    validate_format_marker(format_text)?;

    let index_bytes = index_bytes.ok_or_else(|| "suite is missing index.txt".to_owned())?;
    let index_text =
        std::str::from_utf8(index_bytes).map_err(|e| format!("index.txt is not UTF-8: {e}"))?;
    if scenario_entries.len() > MAX_SCENARIOS {
        return Err(format!(
            "suite has {} scenarios, over {MAX_SCENARIOS}",
            scenario_entries.len()
        ));
    }
    if scenario_entries.is_empty() {
        return Err("suite has no scenarios".to_owned());
    }

    Ok(SuiteFiles {
        index: index_text,
        scenarios: scenario_entries,
    })
}

/// The suite's hash, once its file set and bounds hold (FORMAT.md,
/// Pinning): what a runner compares with its pin before it parses.
pub fn suite_hash(source: &SuiteSource) -> Result<String, String> {
    let mut sorted_files = source.files.clone();
    sorted_files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    suite_files_of(&sorted_files)?;
    Ok(suite_identity(&sorted_files))
}

/// [`validate_suite`], with the check that failed.
pub fn validate_suite_staged(source: &SuiteSource) -> Result<ValidatedSuite, (SuiteStage, String)> {
    let mut sorted_files = source.files.clone();
    sorted_files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let files = suite_files_of(&sorted_files).map_err(|error| (SuiteStage::File, error))?;
    let (statuses, parsed_scenarios) =
        parse_suite(source, &files).map_err(|error| (SuiteStage::Parse, error))?;
    index_suite(source, &sorted_files, &files, statuses, parsed_scenarios)
        .map_err(|error| (SuiteStage::Index, error))
}

/// The header's status names, and the suite's scenarios with their layers.
type ParsedSuite = (BTreeMap<String, i32>, Vec<(Scenario, Layer)>);

/// The header's status names, and every scenario parsed and checked
/// statically.
fn parse_suite(source: &SuiteSource, files: &SuiteFiles<'_>) -> Result<ParsedSuite, String> {
    let statuses = parse_header_statuses(&source.header_text)?;
    let mut parsed_scenarios = Vec::with_capacity(files.scenarios.len());
    for (rel_path, bytes) in &files.scenarios {
        let text =
            std::str::from_utf8(bytes).map_err(|e| format!("{rel_path}: not valid UTF-8: {e}"))?;
        let scenario = try_parse_text(text, Path::new(rel_path), &statuses, |release, at| {
            source
                .released_manifests
                .get(release)
                .cloned()
                .ok_or_else(|| format!("{at}: no released manifest for {release}"))
        })?;
        let layer = derive_layer_from_steps(&scenario)?;
        validate_scenario_statically(&scenario, layer, &statuses)?;
        parsed_scenarios.push((scenario, layer));
    }

    Ok((statuses, parsed_scenarios))
}

/// The index, checked both ways against the parsed scenarios.
fn index_suite(
    source: &SuiteSource,
    sorted_files: &[(String, Vec<u8>)],
    files: &SuiteFiles<'_>,
    statuses: BTreeMap<String, i32>,
    parsed_scenarios: Vec<(Scenario, Layer)>,
) -> Result<ValidatedSuite, String> {
    let index = parse_index(files.index)?;
    let index_row_kinds = parse_index_row_kinds(files.index, &index)?;
    let header_sha256 = super::sha256::hex(source.header_text.as_bytes());
    let suite_hash = suite_identity(sorted_files);

    // Two-way index check over ALL scenarios (ABI + Semantic), preserving the
    // strict existing index mapping.
    let id_covers: Vec<(String, String)> = parsed_scenarios
        .iter()
        .map(|(scenario, _)| (scenario.id.clone(), scenario.covers.clone()))
        .collect();
    check_index(&id_covers, &index)?;

    // Build reverse map from scenario id to all index rows that list it.
    let mut id_to_rows: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (row, ids) in &index {
        for id in ids.iter().flatten() {
            id_to_rows.entry(id.clone()).or_default().push(row.clone());
        }
    }

    let scenarios = parsed_scenarios
        .into_iter()
        .map(|(scenario, layer)| {
            let index_rows = id_to_rows.remove(&scenario.id).unwrap_or_default();
            ValidatedScenario {
                scenario,
                layer,
                index_rows,
            }
        })
        .collect();

    Ok(ValidatedSuite {
        suite_identity: suite_hash,
        header_sha256,
        statuses,
        index_rows: index.keys().cloned().collect(),
        index_row_kinds,
        scenarios,
    })
}

/// Checks `FORMAT.md`'s second line marker against [`FORMATS`].
fn validate_format_marker(format_text: &str) -> Result<(), String> {
    let second_line = format_text
        .lines()
        .nth(1)
        .ok_or_else(|| "FORMAT.md has no second line".to_owned())?;
    let expected = format!("<!-- conformance-formats: {} -->", FORMATS.join(" "));
    if second_line.trim() != expected {
        return Err(format!(
            "FORMAT.md marker `{}` does not match `{expected}`",
            second_line.trim()
        ));
    }
    Ok(())
}

/// Parses `KARYOS_OK` and `KARYOS_E_*` definitions from `karyos.h`.
fn parse_header_statuses(header: &str) -> Result<BTreeMap<String, i32>, String> {
    let mut statuses = BTreeMap::new();
    for line in header.lines() {
        let Some(define) = line.trim().strip_prefix("#define ") else {
            continue;
        };
        let mut parts = define.split_whitespace();
        let (Some(name), Some(raw_value)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name == "KARYOS_OK" || name.starts_with("KARYOS_E_") {
            let value: i32 = raw_value
                .parse()
                .map_err(|e| format!("header status `{name}` has non-i32 `{raw_value}`: {e}"))?;
            statuses.insert(name.to_owned(), value);
        }
    }
    if !statuses.contains_key("KARYOS_OK") {
        return Err("header does not define KARYOS_OK".to_owned());
    }
    Ok(statuses)
}

/// Shared message-argument rule (`FORMAT.md`, Calls, Ops): calls and ops that
/// send a message require exactly one of `payload` or `length`.
fn validate_payload_or_length(
    arguments: &BTreeMap<String, Value>,
    callee: &str,
    at: &str,
) -> Result<(), String> {
    let has_payload = arguments.contains_key("payload");
    let has_length = arguments.contains_key("length");
    if has_payload == has_length {
        return Err(format!(
            "{at}: `{callee}` requires exactly one of `payload` or `length`"
        ));
    }
    Ok(())
}

/// Checks a `call`'s literal argument against its C type in `karyos.h`
/// (`FORMAT.md`, Values, Calls): an integer that fits it, a string, or for the
/// roles lists a string or `null`. A variable's value is known only in a run.
/// An argument with no type here is refused, so a new one cannot go unchecked.
fn validate_abi_argument(
    function: &str,
    name: &str,
    value: &Value,
    at: &str,
) -> Result<(), String> {
    let (lowest, highest) = match name {
        "uri" | "payload" | "handler" => {
            return match value {
                Value::Text(_) | Value::Variable(_) => Ok(()),
                other => Err(format!("{at}: `{name}` must be a string, got {other:?}")),
            };
        }
        "required" | "tags" => {
            let text = match value {
                Value::Text(text) => text,
                Value::Null | Value::Variable(_) => return Ok(()),
                other => {
                    return Err(format!(
                        "{at}: `{name}` must be a string or null, got {other:?}"
                    ));
                }
            };
            let is_word = |word: &str| word.parse::<u64>().is_ok();
            let malformed = text.split(',').find(|entry| match name {
                "tags" => !entry
                    .split_once(':')
                    .is_some_and(|(id, tag)| is_word(id) && is_word(tag)),
                _ => !is_word(entry),
            });
            return match malformed {
                Some(entry) if !text.is_empty() => Err(format!("{at}: `{name}` holds `{entry}`")),
                _ => Ok(()),
            };
        }
        "identity" | "primary" | "standby" => (0, i128::from(u8::MAX)),
        "status" | "stream_id" | "requests" | "responses" | "replay_stream_id" => {
            (i128::from(i32::MIN), i128::from(i32::MAX))
        }
        "reserved_value" => (i128::from(i64::MIN), i128::from(i64::MAX)),
        "length" if function == "karyos_publication_claim" => (0, i128::from(u32::MAX)),
        // `size_t`.
        "length" | "required_count" | "tag_count" => (0, usize::MAX as i128),
        "accepted_size"
        | "allow_unconnected"
        | "attempt"
        | "conflation_keys"
        | "conflation_value_capacity"
        | "detail_size"
        | "domain"
        | "idle_strategy"
        | "key_budget"
        | "lane"
        | "lanes"
        | "limit"
        | "publication_mode"
        | "publishers"
        | "rejoin"
        | "reply"
        | "reserved"
        | "reserved1"
        | "response_bytes"
        | "role"
        | "schedule_capacity"
        | "secondary"
        | "sessions"
        | "size"
        | "strategy"
        | "window" => (0, i128::from(u32::MAX)),
        "after_id"
        | "archive"
        | "archive_client_id"
        | "claim"
        | "client"
        | "client_id"
        | "cluster"
        | "conflated"
        | "conflation_journal_capacity"
        | "deadline_ns"
        | "driver"
        | "epoch"
        | "generation"
        | "group_tag"
        | "idle_sleep_ns"
        | "leader"
        | "publication"
        | "receiver_id"
        | "required_fill"
        | "sequence"
        | "subscription"
        | "tagged_group"
        | "ttl_ns"
        | "tx_time"
        | "value" => (0, i128::from(u64::MAX)),
        _ => return Err(format!("{at}: `{function}` has no type for `{name}`")),
    };
    match value {
        Value::Variable(_) => Ok(()),
        Value::Integer(integer) if (lowest..=highest).contains(integer) => Ok(()),
        Value::Integer(integer) => Err(format!(
            "{at}: `{name}` does not fit its C type, got {integer}"
        )),
        other => Err(format!("{at}: `{name}` must be an integer, got {other:?}")),
    }
}

/// Static validation of every step in a scenario, including ABI-layer `call`
/// scenarios that a semantic runner excludes from execution: closed function
/// names, closed argument sets, required arguments, the type and width of each
/// literal argument of a `call`, null-only and payload-or-length rules, allowed
/// expect keys, header status validity, cluster feature requirement, and
/// variable binding order.
fn validate_scenario_statically(
    scenario: &Scenario,
    layer: Layer,
    statuses: &BTreeMap<String, i32>,
) -> Result<(), String> {
    let name = scenario.file.display();
    let mut bound_vars: BTreeSet<String> = BTreeSet::new();
    if layer == Layer::Semantic {
        if !scenario.features.contains("embedded-driver") {
            bound_vars.insert("driver".to_owned());
        }
        if scenario.features.contains("embedded-network") {
            bound_vars.insert("network_uri".to_owned());
            bound_vars.insert("network_lanes_uri".to_owned());
        }
        if scenario.features.contains("remote-driver") {
            bound_vars.insert("remote_client".to_owned());
            bound_vars.insert("loopback_uri".to_owned());
        }
        if scenario.features.contains("incompatible-driver") {
            bound_vars.insert("refusing_dir".to_owned());
            bound_vars.insert("other_version_dir".to_owned());
        }
        if scenario.features.contains("archive-replay") {
            bound_vars.insert("archive_client".to_owned());
            bound_vars.insert("recording".to_owned());
            bound_vars.insert("recording_end".to_owned());
        }
    }

    for step in &scenario.steps {
        let at = format!("{name}:{}", step.line);
        // Every variable referenced in an argument must already be bound.
        for (arg_name, arg_value) in &step.arguments {
            if let Value::Variable(var) = arg_value
                && !bound_vars.contains(var)
            {
                return Err(format!(
                    "{at}: argument `{arg_name}` uses unbound variable `${var}`"
                ));
            }
        }

        if layer == Layer::Abi {
            let spec = ABI_CALLS
                .iter()
                .find(|spec| spec.name == step.function)
                .ok_or_else(|| format!("{at}: unknown C ABI function `{}`", step.function))?;
            if step.function.starts_with("karyos_cluster_")
                && !scenario.features.contains("cluster")
            {
                return Err(format!(
                    "{at}: `{}` requires `feature cluster`",
                    step.function
                ));
            }
            for arg_name in step.arguments.keys() {
                if !spec.allowed.contains(&arg_name.as_str()) {
                    return Err(format!(
                        "{at}: `{}` takes no argument `{arg_name}`",
                        spec.name
                    ));
                }
            }
            for req in spec.required {
                if !step.arguments.contains_key(*req) {
                    return Err(format!("{at}: `{}` requires argument `{req}`", spec.name));
                }
            }
            for null_arg in spec.null_only {
                if let Some(arg_value) = step.arguments.get(*null_arg)
                    && *arg_value != Value::Null
                {
                    return Err(format!(
                        "{at}: `{null_arg}` takes only null, got {arg_value:?}"
                    ));
                }
            }
            for (arg_name, arg_value) in &step.arguments {
                if !spec.null_only.contains(&arg_name.as_str()) {
                    validate_abi_argument(spec.name, arg_name, arg_value, &at)?;
                }
            }
            if spec.message_arg {
                validate_payload_or_length(&step.arguments, spec.name, &at)?;
            }
            if let Some(handler) = step.arguments.get("handler")
                && !matches!(handler, Value::Text(text) if text == "keep" || text == "reenter")
            {
                return Err(format!(
                    "{at}: `handler` is \"keep\" or \"reenter\", not {handler:?}"
                ));
            }
            match (spec.returns_status, &step.status) {
                (true, Some(status_name)) => {
                    if !statuses.contains_key(status_name) {
                        return Err(format!(
                            "{at}: status `{status_name}` is not defined in karyos.h"
                        ));
                    }
                }
                (true, None) => {
                    return Err(format!(
                        "{at}: `{}` returns a status that `expect` must check",
                        spec.name
                    ));
                }
                (false, Some(status_name)) => {
                    return Err(format!(
                        "{at}: `{}` returns no status, got `{status_name}`",
                        spec.name
                    ));
                }
                (false, None) => {}
            }
            for result_name in step.results.keys() {
                if !spec.results.contains(&result_name.as_str()) {
                    return Err(format!(
                        "{at}: `{}` has no result `{result_name}`",
                        spec.name
                    ));
                }
            }
        } else if SEMANTIC_MESSAGE_OPS.contains(&step.function.as_str()) {
            validate_payload_or_length(&step.arguments, &step.function, &at)?;
        }

        // Bind any variables introduced by `expect` equality results.
        for (result_name, expected) in &step.results {
            match expected {
                Expected::Equal(Value::Variable(var)) => {
                    bound_vars.insert(var.clone());
                }
                Expected::AtLeast(Value::Variable(var)) if !bound_vars.contains(var) => {
                    return Err(format!(
                        "{at}: `{result_name}>=` uses unbound variable `${var}`"
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Semantic target identity pinned by a semantic runner (`FORMAT.md`,
/// Pinning, Versions -> Semantic target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticTarget {
    pub core_release: String,
    pub protocol_version: u32,
    /// The ABI version that `core_release` declares (`karyos_abi_version`).
    pub declared_abi: [u32; 3],
}

impl SemanticTarget {
    /// Validates that `core_release` is a non-empty token with no whitespace
    /// or control characters and `protocol_version` is non-zero.
    pub fn validate(&self) -> Result<(), String> {
        if self.core_release.is_empty()
            || self
                .core_release
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!(
                "invalid semantic target core_release `{}`: must be non-empty and contain no whitespace or control characters",
                self.core_release
            ));
        }
        if self.protocol_version == 0 {
            return Err("invalid semantic target protocol_version 0: must be non-zero".to_owned());
        }
        Ok(())
    }

    /// Pinning line for a semantic runner (`FORMAT.md`, Pinning):
    /// `suite <sha256> core <release> protocol <version>`.
    pub fn pinning_line(&self, suite_hash: &str) -> String {
        format!(
            "suite {suite_hash} core {} protocol {}",
            self.core_release, self.protocol_version
        )
    }
}

#[cfg(not(karyos_package))]
fn live_protocol_version() -> Result<u32, String> {
    Ok(karyos_ffi::c_header::KARYOS_PROTOCOL_VERSION)
}

#[cfg(karyos_package)]
fn live_protocol_version() -> Result<u32, String> {
    let header = std::fs::read_to_string(crate::root().join("include/karyos.h"))
        .map_err(|error| format!("read include/karyos.h: {error}"))?;
    for line in header.lines() {
        let Some(define) = line.trim().strip_prefix("#define ") else {
            continue;
        };
        let mut parts = define.split_whitespace();
        if parts.next() == Some("KARYOS_PROTOCOL_VERSION") {
            let raw = parts.next().ok_or_else(|| {
                "include/karyos.h defines KARYOS_PROTOCOL_VERSION with no value".to_owned()
            })?;
            return raw
                .parse::<u32>()
                .map_err(|error| format!("KARYOS_PROTOCOL_VERSION has non-u32 `{raw}`: {error}"));
        }
    }
    Err("include/karyos.h does not define KARYOS_PROTOCOL_VERSION".to_owned())
}

/// The live semantic target. Only `declared_abi` is read from the linked
/// library, by calling `karyos_abi_version`. `core_release` is this test
/// crate's `CARGO_PKG_VERSION`, and `protocol_version` is
/// `KARYOS_PROTOCOL_VERSION` as `karyos_ffi` defines it, or as the package's
/// `karyos.h` does under `karyos_package`: a library of the same ABI version
/// built from another release is not detected.
pub fn live_binary_target() -> Result<SemanticTarget, String> {
    let (status, declared_abi) = crate::abi::abi_version();
    if status != 0 {
        return Err(format!("karyos_abi_version failed with status {status}"));
    }
    let target = SemanticTarget {
        core_release: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: live_protocol_version()?,
        declared_abi,
    };
    target.validate()?;
    Ok(target)
}

/// Validates that `platform` is non-empty and contains no whitespace or
/// control characters (including line breaks).
fn validate_platform(platform: &str) -> Result<(), String> {
    if platform.is_empty()
        || platform.trim().is_empty()
        || platform
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "invalid platform `{platform}`: must be non-empty with no whitespace or control characters"
        ));
    }
    Ok(())
}

/// Configuration of a semantic selection and execution run.
#[derive(Debug, Clone)]
pub struct SemanticRunnerConfig {
    pub target: SemanticTarget,
    pub platform: String,
    pub step: usize,
    pub offered: BTreeSet<String>,
    pub absent: BTreeSet<String>,
}

impl SemanticRunnerConfig {
    /// Validates target, platform, step bounds, closed feature partition, and
    /// ABI floors before any scenario is filtered or executed.
    pub fn new(
        target: SemanticTarget,
        platform: impl Into<String>,
        step_name: &str,
        offered: &[&str],
        absent: &[&str],
    ) -> Result<Self, String> {
        target.validate()?;
        let platform = platform.into();
        validate_platform(&platform)?;
        let step = STEPS
            .iter()
            .position(|known| *known == step_name)
            .ok_or_else(|| format!("unknown step `{step_name}`"))?;

        let mut offered_set = BTreeSet::new();
        for &feature in offered {
            if !offered_set.insert(feature.to_owned()) {
                return Err(format!("offered feature `{feature}` listed twice"));
            }
        }

        let mut absent_set = BTreeSet::new();
        for &feature in absent {
            if !absent_set.insert(feature.to_owned()) {
                return Err(format!("absent feature `{feature}` listed twice"));
            }
        }

        let config = Self {
            target,
            platform,
            step,
            offered: offered_set,
            absent: absent_set,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates target, platform, step bounds, suite ABI range, known feature
    /// names, offered feature ABI floors, and the complete disjoint feature
    /// partition.
    pub fn validate(&self) -> Result<(), String> {
        self.target.validate()?;
        validate_platform(&self.platform)?;
        let _ = self.step_name()?;
        if !suite_runs_on(self.target.declared_abi) {
            return Err(format!(
                "declared ABI {}.{}.{} is outside suite range",
                self.target.declared_abi[0],
                self.target.declared_abi[1],
                self.target.declared_abi[2]
            ));
        }

        for feature in &self.offered {
            if !FEATURES.contains(&feature.as_str()) {
                return Err(format!("unknown offered feature `{feature}`"));
            }
            if !feature_runs_on(feature, self.target.declared_abi) {
                return Err(format!(
                    "offered feature `{feature}` is below its ABI floor for {}.{}.{}",
                    self.target.declared_abi[0],
                    self.target.declared_abi[1],
                    self.target.declared_abi[2]
                ));
            }
        }

        for feature in &self.absent {
            if !FEATURES.contains(&feature.as_str()) {
                return Err(format!("unknown absent feature `{feature}`"));
            }
            if self.offered.contains(feature) {
                return Err(format!("feature `{feature}` is both offered and absent"));
            }
        }

        let missing: Vec<&str> = FEATURES
            .iter()
            .copied()
            .filter(|&feature| !self.offered.contains(feature) && !self.absent.contains(feature))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "features neither offered nor absent: {}",
                missing.join(", ")
            ));
        }

        Ok(())
    }

    pub fn step_name(&self) -> Result<&'static str, String> {
        STEPS.get(self.step).copied().ok_or_else(|| {
            format!(
                "step index {} is out of range (max {})",
                self.step,
                STEPS.len().saturating_sub(1)
            )
        })
    }

    /// Declaration line (`FORMAT.md`, Reporting):
    /// `step <step> offers <feature ...|none> absent <feature ...|none>`.
    ///
    /// Re-validates the configuration (non-recursively) so post-construction
    /// mutations cannot emit a forged or malformed declaration line.
    pub fn declaration_line(&self) -> Result<String, String> {
        self.validate()?;
        let step_name = self.step_name()?;
        let fmt_list = |set: &BTreeSet<String>| {
            if set.is_empty() {
                "none".to_owned()
            } else {
                set.iter().cloned().collect::<Vec<_>>().join(" ")
            }
        };
        Ok(format!(
            "step {step_name} offers {} absent {}",
            fmt_list(&self.offered),
            fmt_list(&self.absent)
        ))
    }
}

/// Outcome of a semantic-layer (`op`) scenario in a semantic runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticOutcome {
    Passed,
    Failed(String),
    Skipped,
    Later,
    Unsupported(String),
}

impl std::fmt::Display for SemanticOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passed => f.write_str("passed"),
            Self::Failed(reason) => write!(f, "failed ({reason})"),
            Self::Skipped => f.write_str("skipped"),
            Self::Later => f.write_str("later"),
            Self::Unsupported(feature) => write!(f, "unsupported {feature}"),
        }
    }
}

/// Disposition of a scenario in the separate accountancy ledger.
///
/// ABI-layer (`call`) scenarios ALWAYS carry [`Disposition::ExcludedAbiLayer`]
/// and NEVER [`Disposition::Semantic`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// Excluded from semantic execution because the scenario's parsed steps
    /// are ABI-layer `call`s. Never tagged `skipped` or `passed`.
    ExcludedAbiLayer,
    /// Semantic-layer (`op`) outcome.
    Semantic(SemanticOutcome),
}

/// One row of the separate accountancy ledger, mapping a scenario id to its
/// index row(s), derived layer, format, and disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: String,
    pub format: u8,
    pub layer: Layer,
    pub index_rows: Vec<String>,
    pub disposition: Disposition,
}

/// Separate accountancy ledger covering every scenario id in the suite.
#[derive(Debug, Clone)]
pub struct AccountancyLedger {
    pub total_suite_scenarios: usize,
    pub entries: BTreeMap<String, LedgerEntry>,
}

impl AccountancyLedger {
    pub fn abi_excluded_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.disposition == Disposition::ExcludedAbiLayer)
            .count()
    }

    pub fn semantic_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| matches!(entry.disposition, Disposition::Semantic(_)))
            .count()
    }

    /// Audits structural invariants of the ledger:
    /// - entry count equals `total_suite_scenarios`;
    /// - every `Layer::Abi` entry has `Disposition::ExcludedAbiLayer` (never
    ///   `Passed`, `Skipped`, `Later`, `Unsupported`, or `Failed`);
    /// - every `Layer::Semantic` entry has `Disposition::Semantic(_)`.
    pub fn audit(&self) -> Result<(), String> {
        if self.entries.len() != self.total_suite_scenarios {
            return Err(format!(
                "ledger has {} entries, expected total {}",
                self.entries.len(),
                self.total_suite_scenarios
            ));
        }
        for (id, entry) in &self.entries {
            if id != &entry.id {
                return Err(format!(
                    "ledger key `{id}` differs from entry id `{}`",
                    entry.id
                ));
            }
            if entry.index_rows.is_empty() {
                return Err(format!("ledger entry `{id}` has no index row"));
            }
            match (entry.layer, &entry.disposition) {
                (Layer::Abi, Disposition::ExcludedAbiLayer) => {}
                (Layer::Abi, Disposition::Semantic(fake)) => {
                    return Err(format!(
                        "ABI-layer call `{id}` has illegal semantic disposition `{fake}`"
                    ));
                }
                (Layer::Semantic, Disposition::Semantic(_)) => {}
                (Layer::Semantic, Disposition::ExcludedAbiLayer) => {
                    return Err(format!(
                        "semantic scenario `{id}` was illegally marked ExcludedAbiLayer"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Result of running the reference semantic harness against a validated suite.
#[derive(Debug, Clone)]
pub struct SemanticRunReport {
    pub suite_identity: String,
    pub header_sha256: String,
    pub target: SemanticTarget,
    pub platform: String,
    pub step: String,
    pub offered_features: BTreeSet<String>,
    pub absent_features: BTreeSet<String>,
    pub pinning_line: String,
    pub declaration_line: String,
    /// Semantic-only report lines (`<id> <outcome>`), never containing any
    /// ABI-layer `call` scenario.
    pub semantic_report: BTreeMap<String, SemanticOutcome>,
    /// Separate accountancy ledger mapping EVERY suite scenario id (ABI +
    /// Semantic) to its index row(s), derived layer, and disposition.
    pub ledger: AccountancyLedger,
    /// Exact set of scenario ids that entered semantic execution.
    pub executed_ids: BTreeSet<String>,
}

/// Effective `since` step of a semantic scenario for a semantic runner
/// (`FORMAT.md`, Versions -> Semantic target, Reporting): `op.library.version`'s
/// `since B0` reads as `B1`, so at `B0` it is `later` and from `B1` onward it
/// is required.
pub fn effective_semantic_since(scenario: &Scenario) -> Option<usize> {
    if scenario.id == "op.library.version" && scenario.since == Some(0) {
        Some(1)
    } else {
        scenario.since
    }
}

/// Classifies a single semantic-layer (`op`) scenario in `FORMAT.md`'s
/// required order: `abi` (`skipped`), `since` (`later`, with the semantic B0
/// exception), then `features` (`unsupported <feature>`). Returns `Ok(None)`
/// when the scenario is eligible to execute.
pub fn classify_semantic_scenario(
    scenario: &Scenario,
    layer: Layer,
    config: &SemanticRunnerConfig,
) -> Result<Option<SemanticOutcome>, String> {
    config.validate()?;
    if layer != Layer::Semantic {
        return Err(format!(
            "refused to classify ABI-layer scenario `{}` as semantic",
            scenario.id
        ));
    }
    let declared_minor = (config.target.declared_abi[0], config.target.declared_abi[1]);
    if !runs(scenario.abi, declared_minor) {
        return Ok(Some(SemanticOutcome::Skipped));
    }
    if effective_semantic_since(scenario).is_some_and(|since| since > config.step) {
        return Ok(Some(SemanticOutcome::Later));
    }
    if let Some(missing) = scenario
        .features
        .iter()
        .find(|feature| !config.offered.contains(feature.as_str()))
    {
        if !config.absent.contains(missing.as_str()) {
            return Err(format!(
                "{}: feature `{missing}` is neither offered nor declared absent",
                scenario.id
            ));
        }
        return Ok(Some(SemanticOutcome::Unsupported(missing.clone())));
    }
    Ok(None)
}

/// Runs the semantic selection and accountancy harness against `suite`.
///
/// - Validates `config`, verifies `live_target == config.target`, and verifies
///   `live_target == live_binary_target()?` before executing any scenario (even
///   at B0 or when the eligible set is empty and zero callbacks run).
/// - Never lets any `Layer::Abi` (`call`) scenario enter `execute_semantic`.
/// - Never tags any `Layer::Abi` scenario as `skipped` or `passed`.
/// - Records every scenario in the separate [`AccountancyLedger`].
pub fn run_semantic_harness<F>(
    suite: &ValidatedSuite,
    config: &SemanticRunnerConfig,
    live_target: &SemanticTarget,
    execute_semantic: F,
) -> Result<SemanticRunReport, String>
where
    F: FnMut(&ValidatedScenario, &BTreeMap<String, i32>, &SemanticTarget) -> SemanticOutcome,
{
    config.validate()?;
    live_target.validate()?;
    if live_target != &config.target {
        return Err(format!(
            "semantic target mismatch: pinned {:?}, live {:?}",
            config.target, live_target
        ));
    }
    let actual_target = live_binary_target()?;
    if live_target != &actual_target {
        return Err(format!(
            "live target {live_target:?} does not match linked binary {actual_target:?}"
        ));
    }
    run_semantic_harness_inner(suite, config, live_target, execute_semantic)
}

/// Fixture-only helper for testing synthetic target pinning without binding to
/// the linked binary. Never use this to represent a real conformance run or a
/// B0 pass.
pub fn run_semantic_harness_with_synthetic_target<F>(
    suite: &ValidatedSuite,
    config: &SemanticRunnerConfig,
    synthetic_live_target: &SemanticTarget,
    execute_semantic: F,
) -> Result<SemanticRunReport, String>
where
    F: FnMut(&ValidatedScenario, &BTreeMap<String, i32>, &SemanticTarget) -> SemanticOutcome,
{
    config.validate()?;
    synthetic_live_target.validate()?;
    if synthetic_live_target != &config.target {
        return Err(format!(
            "semantic target mismatch: pinned {:?}, live {:?}",
            config.target, synthetic_live_target
        ));
    }
    run_semantic_harness_inner(suite, config, synthetic_live_target, execute_semantic)
}

fn run_semantic_harness_inner<F>(
    suite: &ValidatedSuite,
    config: &SemanticRunnerConfig,
    live_target: &SemanticTarget,
    mut execute_semantic: F,
) -> Result<SemanticRunReport, String>
where
    F: FnMut(&ValidatedScenario, &BTreeMap<String, i32>, &SemanticTarget) -> SemanticOutcome,
{
    let step_name = config.step_name()?;
    let declaration_line = config.declaration_line()?;

    let mut semantic_report = BTreeMap::new();
    let mut ledger_entries = BTreeMap::new();
    let mut executed_ids = BTreeSet::new();

    for entry in &suite.scenarios {
        let id = entry.scenario.id.clone();
        match entry.layer {
            Layer::Abi => {
                // ABI-layer calls NEVER enter semantic execution and NEVER
                // appear in semantic_report as skipped or passed.
                ledger_entries.insert(
                    id.clone(),
                    LedgerEntry {
                        id,
                        format: entry.scenario.format,
                        layer: Layer::Abi,
                        index_rows: entry.index_rows.clone(),
                        disposition: Disposition::ExcludedAbiLayer,
                    },
                );
            }
            Layer::Semantic => {
                let outcome =
                    match classify_semantic_scenario(&entry.scenario, entry.layer, config)? {
                        Some(non_exec) => non_exec,
                        None => {
                            executed_ids.insert(id.clone());
                            execute_semantic(entry, &suite.statuses, live_target)
                        }
                    };
                semantic_report.insert(id.clone(), outcome.clone());
                ledger_entries.insert(
                    id.clone(),
                    LedgerEntry {
                        id,
                        format: entry.scenario.format,
                        layer: Layer::Semantic,
                        index_rows: entry.index_rows.clone(),
                        disposition: Disposition::Semantic(outcome),
                    },
                );
            }
        }
    }

    let ledger = AccountancyLedger {
        total_suite_scenarios: suite.scenarios.len(),
        entries: ledger_entries,
    };
    ledger.audit()?;

    Ok(SemanticRunReport {
        suite_identity: suite.suite_identity.clone(),
        header_sha256: suite.header_sha256.clone(),
        target: config.target.clone(),
        platform: config.platform.clone(),
        step: step_name.to_owned(),
        offered_features: config.offered.clone(),
        absent_features: config.absent.clone(),
        pinning_line: config.target.pinning_line(&suite.suite_identity),
        declaration_line,
        semantic_report,
        ledger,
        executed_ids,
    })
}

/// Executes a single semantic-layer (`op`) scenario through the existing
/// reference semantic adapter (`support::semantic::Adapter`), sharing the
/// process-wide scenario execution guard and step helpers with `conformance::run`
/// and refusing any `Layer::Abi` scenario at the execution boundary.
pub fn execute_via_reference_adapter(
    entry: &ValidatedScenario,
    statuses: &BTreeMap<String, i32>,
    live_target: &SemanticTarget,
) -> SemanticOutcome {
    execute_with_fault(entry, statuses, live_target, None)
}

/// [`execute_via_reference_adapter`] over an adapter whose polls with a
/// handler break `fault`, for the negative controls.
pub fn execute_with_fault(
    entry: &ValidatedScenario,
    statuses: &BTreeMap<String, i32>,
    live_target: &SemanticTarget,
    fault: Option<Fault>,
) -> SemanticOutcome {
    if entry.layer != Layer::Semantic {
        return SemanticOutcome::Failed(format!(
            "execution boundary refused ABI-layer scenario `{}`",
            entry.scenario.id
        ));
    }
    if let Err(err) = live_target.validate() {
        return SemanticOutcome::Failed(err);
    }
    let actual_target = match live_binary_target() {
        Ok(target) => target,
        Err(err) => return SemanticOutcome::Failed(err),
    };
    if live_target != &actual_target {
        return SemanticOutcome::Failed(format!(
            "live target {live_target:?} does not match linked binary {actual_target:?}"
        ));
    }
    let scenario = &entry.scenario;
    // Features whose fixture variables require an external host Runner
    // (`runner.archive` or `runner.incompatible`), which the local reference
    // adapter does not provision.
    const UNPROVISIONED_LOCAL_ADAPTER_FEATURES: [&str; 3] =
        ["archive-replay", "incompatible-driver", "remote-driver"];
    let unprovisioned: Vec<&str> = UNPROVISIONED_LOCAL_ADAPTER_FEATURES
        .into_iter()
        .filter(|feature| scenario.features.contains(*feature))
        .collect();
    if !unprovisioned.is_empty() {
        return SemanticOutcome::Failed(format!(
            "local reference adapter cannot execute scenario `{}`: required external host feature(s) not provisioned: {} (no Runner host is available for these features)",
            scenario.id,
            unprovisioned.join(", ")
        ));
    }
    let name = scenario.file.display();
    let _guard = acquire_scenario_execution_guard(|| {});
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut adapter = semantic::Adapter::new(statuses);
        adapter.fault = fault;
        let mut variables: BTreeMap<String, Value> = BTreeMap::new();
        provision_local_semantic_variables(scenario, true, &mut adapter, &mut variables);
        for step in &scenario.steps {
            let at = format!("{name}:{}", step.line);
            assert_eq!(
                step.layer,
                Layer::Semantic,
                "{at}: ABI call `{}` attempted inside semantic executor",
                step.function
            );
            let bound = bind_step_arguments(step, &variables, &at);
            let results = run_semantic_op_step(&mut adapter, step, &bound, &at);
            if step.function == "library.version" && step.status.as_deref() == Some("ok") {
                // Verify declared ABI (major, minor, and patch) matches the
                // live adapter's answer.
                assert_eq!(
                    results.get("major"),
                    Some(&Value::Integer(i128::from(live_target.declared_abi[0]))),
                    "{at}: library.version major mismatch"
                );
                assert_eq!(
                    results.get("minor"),
                    Some(&Value::Integer(i128::from(live_target.declared_abi[1]))),
                    "{at}: library.version minor mismatch"
                );
                assert_eq!(
                    results.get("patch"),
                    Some(&Value::Integer(i128::from(live_target.declared_abi[2]))),
                    "{at}: library.version patch mismatch"
                );
            }
            check_step_results(step, &results, &mut variables, &at);
        }
        adapter.close_all();
    }));
    match result {
        Ok(()) => SemanticOutcome::Passed,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "panic during semantic execution".to_owned());
            SemanticOutcome::Failed(msg)
        }
    }
}

/// Reason why a semantic-layer (`op`) scenario on a row is ineligible for a
/// given semantic run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IneligibleReason {
    Skipped,
    Later,
    Unsupported(String),
}

/// Real-data-constrained classification of a row that has semantic-layer
/// (`op`) scenarios, all of which are ineligible for the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IneligibleRowDetail {
    /// True when the row is a mixed row (also lists ABI-layer `call`
    /// scenarios, which never count as semantic).
    pub mixed_with_abi: bool,
    /// Exact non-empty set of ineligibility reasons across the row's
    /// semantic-layer scenarios.
    pub reasons: BTreeSet<IneligibleReason>,
}

/// Exhaustive, disjoint partition of every `index.txt` row for a semantic run.
///
/// Stored as `Vec` so `verify_manifest` detects duplicates within a bucket,
/// overlap across buckets, omissions, unknown rows, and reasons that disagree
/// with the independently validated suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRowPartition {
    /// Exact set of rows with at least one eligible semantic-layer scenario
    /// (may be semantic-only or mixed with ABI-layer calls).
    pub applicable_rows: Vec<String>,
    /// Rows marked `outside <reason>` in `index.txt`.
    pub outside_rows: Vec<String>,
    /// Rows marked `pending issue <N> <reason>` in `index.txt`.
    pub pending_rows: Vec<String>,
    /// Rows whose scenarios are exclusively ABI-layer (`call`).
    pub abi_only_rows: Vec<String>,
    /// Rows that have semantic-layer scenarios (optionally mixed with
    /// ABI-layer calls), all of which are ineligible for this run.
    pub ineligible_semantic_rows: Vec<(String, IneligibleRowDetail)>,
}

/// Independently derives the exhaustive, disjoint index row partition for
/// `suite` under `config`. Never allows an ABI-layer `call` to count as
/// semantic coverage.
pub fn derive_index_row_partition(
    suite: &ValidatedSuite,
    config: &SemanticRunnerConfig,
) -> Result<IndexRowPartition, String> {
    config.validate()?;
    let suite_by_id: BTreeMap<&str, &ValidatedScenario> = suite
        .scenarios
        .iter()
        .map(|entry| (entry.scenario.id.as_str(), entry))
        .collect();

    let mut applicable_rows = Vec::new();
    let mut outside_rows = Vec::new();
    let mut pending_rows = Vec::new();
    let mut abi_only_rows = Vec::new();
    let mut ineligible_semantic_rows = Vec::new();

    for (row, kind) in &suite.index_row_kinds {
        match kind {
            IndexRowKind::Outside => outside_rows.push(row.clone()),
            IndexRowKind::Pending => pending_rows.push(row.clone()),
            IndexRowKind::Scenarios(ids) => {
                let mut has_abi = false;
                let mut has_semantic = false;
                let mut has_eligible_semantic = false;
                let mut reasons = BTreeSet::new();

                for id in ids {
                    let validated = suite_by_id
                        .get(id.as_str())
                        .ok_or_else(|| format!("index row `{row}` references unknown id `{id}`"))?;
                    match validated.layer {
                        Layer::Abi => {
                            has_abi = true;
                        }
                        Layer::Semantic => {
                            has_semantic = true;
                            match classify_semantic_scenario(
                                &validated.scenario,
                                validated.layer,
                                config,
                            )? {
                                None => {
                                    has_eligible_semantic = true;
                                }
                                Some(SemanticOutcome::Skipped) => {
                                    reasons.insert(IneligibleReason::Skipped);
                                }
                                Some(SemanticOutcome::Later) => {
                                    reasons.insert(IneligibleReason::Later);
                                }
                                Some(SemanticOutcome::Unsupported(feature)) => {
                                    reasons.insert(IneligibleReason::Unsupported(feature));
                                }
                                Some(other) => {
                                    return Err(format!(
                                        "unexpected non-exec outcome `{other}` for `{id}`"
                                    ));
                                }
                            }
                        }
                    }
                }

                if !has_semantic {
                    abi_only_rows.push(row.clone());
                } else if has_eligible_semantic {
                    applicable_rows.push(row.clone());
                } else {
                    ineligible_semantic_rows.push((
                        row.clone(),
                        IneligibleRowDetail {
                            mixed_with_abi: has_abi,
                            reasons,
                        },
                    ));
                }
            }
        }
    }

    Ok(IndexRowPartition {
        applicable_rows,
        outside_rows,
        pending_rows,
        abi_only_rows,
        ineligible_semantic_rows,
    })
}

/// An explicit, test-only required manifest scoped to suite identity, header
/// hash, target, platform, step, approved absences, exact case sets, required
/// semantic outcomes, and an exhaustive disjoint index row partition. Never
/// derived permissively from the current passing set.
#[derive(Debug, Clone)]
pub struct RequiredManifest {
    pub fixture_name: String,
    pub suite_identity: String,
    pub header_sha256: String,
    pub target: SemanticTarget,
    pub platform: String,
    pub step: String,
    pub approved_absent_features: BTreeSet<String>,
    pub expected_total_scenarios: usize,
    pub expected_abi_excluded_ids: BTreeSet<String>,
    pub required_semantic_outcomes: BTreeMap<String, SemanticOutcome>,
    pub row_partition: IndexRowPartition,
    /// Explicitly permits empty `applicable_rows` and zero executed ops only
    /// for the static B0 semantic profile when it has no required ops and
    /// `op.library.version` is `later`.
    pub allow_b0_empty_applicable_rows: bool,
}

/// Verifies a [`SemanticRunReport`] against an explicit [`RequiredManifest`]
/// and the independently validated [`ValidatedSuite`].
pub fn verify_manifest(
    report: &SemanticRunReport,
    manifest: &RequiredManifest,
    suite: &ValidatedSuite,
) -> Result<(), String> {
    if manifest.fixture_name.trim().is_empty() {
        return Err("manifest must carry a non-empty fixture name".to_owned());
    }
    report.ledger.audit()?;

    // Suite identity and header hash must match the independently validated
    // suite across both report and manifest (no identity or header drift).
    if report.suite_identity != manifest.suite_identity {
        return Err(format!(
            "suite identity mismatch: run `{}`, manifest `{}`",
            report.suite_identity, manifest.suite_identity
        ));
    }
    if report.suite_identity != suite.suite_identity {
        return Err(format!(
            "suite identity drift against validated suite: report `{}`, validated `{}`",
            report.suite_identity, suite.suite_identity
        ));
    }
    if report.header_sha256 != manifest.header_sha256 {
        return Err(format!(
            "header sha256 mismatch: run `{}`, manifest `{}`",
            report.header_sha256, manifest.header_sha256
        ));
    }
    if report.header_sha256 != suite.header_sha256 {
        return Err(format!(
            "header sha256 drift against validated suite: report `{}`, validated `{}`",
            report.header_sha256, suite.header_sha256
        ));
    }
    report.target.validate()?;
    manifest.target.validate()?;
    if report.target != manifest.target {
        return Err(format!(
            "target mismatch: run {:?}, manifest {:?}",
            report.target, manifest.target
        ));
    }
    validate_platform(&report.platform)?;
    validate_platform(&manifest.platform)?;
    if report.platform != manifest.platform {
        return Err(format!(
            "platform mismatch: run `{}`, manifest `{}`",
            report.platform, manifest.platform
        ));
    }
    if report.step != manifest.step {
        return Err(format!(
            "step mismatch: run `{}`, manifest `{}`",
            report.step, manifest.step
        ));
    }

    // Closed feature partition, approved absences, ABI floors, and exact
    // pinning / declaration text verification (no drift, no illegal absences).
    let all_known: BTreeSet<String> = FEATURES.iter().map(|s| (*s).to_owned()).collect();
    if !report.offered_features.is_disjoint(&report.absent_features) {
        return Err("runner features overlap between offered and absent".to_owned());
    }
    let declared: BTreeSet<String> = report
        .offered_features
        .union(&report.absent_features)
        .cloned()
        .collect();
    if declared != all_known {
        return Err("runner feature declaration does not cover the closed feature set".to_owned());
    }
    for feature in &manifest.approved_absent_features {
        if !all_known.contains(feature) {
            return Err(format!(
                "manifest approves unknown absent feature `{feature}`"
            ));
        }
    }
    if report.absent_features != manifest.approved_absent_features {
        let illegal: Vec<&str> = report
            .absent_features
            .difference(&manifest.approved_absent_features)
            .map(String::as_str)
            .collect();
        let unexpected_offered: Vec<&str> = manifest
            .approved_absent_features
            .difference(&report.absent_features)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "feature drift: unapproved absent={illegal:?}, unexpectedly offered={unexpected_offered:?}"
        ));
    }

    let expected_offered_vec: Vec<&str> = FEATURES
        .iter()
        .copied()
        .filter(|f| !manifest.approved_absent_features.contains(*f))
        .collect();
    let expected_absent_vec: Vec<&str> = FEATURES
        .iter()
        .copied()
        .filter(|f| manifest.approved_absent_features.contains(*f))
        .collect();
    let expected_config = SemanticRunnerConfig::new(
        manifest.target.clone(),
        manifest.platform.clone(),
        &manifest.step,
        &expected_offered_vec,
        &expected_absent_vec,
    )?;

    if report.offered_features != expected_config.offered
        || report.absent_features != expected_config.absent
    {
        return Err(
            "runner offered/absent sets disagree with manifest feature partition".to_owned(),
        );
    }

    let expected_pinning = expected_config.target.pinning_line(&suite.suite_identity);
    if report.pinning_line != expected_pinning {
        return Err(format!(
            "pinning line drift: run `{}`, expected `{expected_pinning}`",
            report.pinning_line
        ));
    }
    let expected_declaration = expected_config.declaration_line()?;
    if report.declaration_line != expected_declaration {
        return Err(format!(
            "declaration line drift: run `{}`, expected `{expected_declaration}`",
            report.declaration_line
        ));
    }

    // Total count against both manifest and independently validated suite.
    if report.ledger.total_suite_scenarios != manifest.expected_total_scenarios {
        return Err(format!(
            "suite count mismatch: run {}, manifest {}",
            report.ledger.total_suite_scenarios, manifest.expected_total_scenarios
        ));
    }
    if suite.scenarios.len() != manifest.expected_total_scenarios {
        return Err(format!(
            "validated suite count mismatch: validated {}, manifest {}",
            suite.scenarios.len(),
            manifest.expected_total_scenarios
        ));
    }
    if !manifest.expected_abi_excluded_ids.is_disjoint(
        &manifest
            .required_semantic_outcomes
            .keys()
            .cloned()
            .collect(),
    ) {
        return Err(
            "manifest lists an id in both expected_abi_excluded_ids and required_semantic_outcomes"
                .to_owned(),
        );
    }

    // Independently verify every ledger entry's existence, format, layer,
    // and exact index row set against the validated suite (never trusting
    // report-claimed layers or rows, and rejecting swapped/missing/invented rows).
    let suite_by_id: BTreeMap<&str, &ValidatedScenario> = suite
        .scenarios
        .iter()
        .map(|entry| (entry.scenario.id.as_str(), entry))
        .collect();
    if report.ledger.entries.len() != suite_by_id.len() {
        return Err(format!(
            "ledger entry count {} differs from validated suite {}",
            report.ledger.entries.len(),
            suite_by_id.len()
        ));
    }

    let mut validated_abi_ids = BTreeSet::new();
    let mut validated_semantic_ids = BTreeSet::new();
    for (&id, validated) in &suite_by_id {
        let ledger_entry = report
            .ledger
            .entries
            .get(id)
            .ok_or_else(|| format!("ledger missing validated scenario `{id}`"))?;
        if ledger_entry.format != validated.scenario.format {
            return Err(format!(
                "ledger format mismatch for `{id}`: got {}, validated {}",
                ledger_entry.format, validated.scenario.format
            ));
        }
        if ledger_entry.layer != validated.layer {
            return Err(format!(
                "ledger layer mismatch for `{id}`: got {:?}, validated {:?}",
                ledger_entry.layer, validated.layer
            ));
        }
        if ledger_entry.index_rows != validated.index_rows {
            return Err(format!(
                "ledger index_rows mismatch for `{id}`: got {:?}, validated {:?}",
                ledger_entry.index_rows, validated.index_rows
            ));
        }
        match validated.layer {
            Layer::Abi => {
                validated_abi_ids.insert(id.to_owned());
            }
            Layer::Semantic => {
                validated_semantic_ids.insert(id.to_owned());
            }
        }
    }

    let actual_abi_ids: BTreeSet<String> = report
        .ledger
        .entries
        .iter()
        .filter(|&(_, entry)| entry.disposition == Disposition::ExcludedAbiLayer)
        .map(|(id, _)| id.clone())
        .collect();
    if actual_abi_ids != manifest.expected_abi_excluded_ids || actual_abi_ids != validated_abi_ids {
        let extra: Vec<&str> = actual_abi_ids
            .difference(&manifest.expected_abi_excluded_ids)
            .map(String::as_str)
            .collect();
        let missing: Vec<&str> = manifest
            .expected_abi_excluded_ids
            .difference(&actual_abi_ids)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "ABI-excluded case set mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    // Ensure no ABI-layer scenario ever appeared in semantic_report or executed_ids.
    for abi_id in &validated_abi_ids {
        if report.semantic_report.contains_key(abi_id) {
            return Err(format!(
                "ABI-layer call `{abi_id}` illegally appeared in semantic report"
            ));
        }
        if report.executed_ids.contains(abi_id) {
            return Err(format!(
                "ABI-layer call `{abi_id}` illegally entered semantic execution"
            ));
        }
    }

    // Exact semantic case set check against both manifest and validated suite.
    let actual_semantic_ids: BTreeSet<String> = report.semantic_report.keys().cloned().collect();
    let expected_semantic_ids: BTreeSet<String> = manifest
        .required_semantic_outcomes
        .keys()
        .cloned()
        .collect();
    if actual_semantic_ids != expected_semantic_ids || actual_semantic_ids != validated_semantic_ids
    {
        let extra: Vec<&str> = actual_semantic_ids
            .difference(&expected_semantic_ids)
            .map(String::as_str)
            .collect();
        let missing: Vec<&str> = expected_semantic_ids
            .difference(&actual_semantic_ids)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "semantic case set mismatch: extra={extra:?}, missing={missing:?}"
        ));
    }

    // Independently classify every semantic scenario against ABI / since /
    // features to validate both the manifest's required outcomes and the
    // report's actual outcomes, and compute the exact eligible execution set.
    let mut expected_eligible_ids: BTreeSet<String> = BTreeSet::new();
    let mut passed_rows: BTreeSet<String> = BTreeSet::new();
    for id in &validated_semantic_ids {
        let validated = suite_by_id[id.as_str()];
        let required_outcome = manifest
            .required_semantic_outcomes
            .get(id)
            .ok_or_else(|| format!("manifest missing semantic outcome for `{id}`"))?;
        let actual = report
            .semantic_report
            .get(id)
            .ok_or_else(|| format!("missing semantic outcome for `{id}`"))?;
        if matches!(actual, SemanticOutcome::Failed(_)) {
            return Err(format!("semantic scenario `{id}` failed: {actual}"));
        }

        match classify_semantic_scenario(&validated.scenario, validated.layer, &expected_config)? {
            None => {
                // Eligible / applicable scenario: must be required to Pass
                // (never Skipped, Later, Unsupported, or Failed) and must pass.
                expected_eligible_ids.insert(id.clone());
                if *required_outcome != SemanticOutcome::Passed {
                    return Err(format!(
                        "manifest requires non-passing outcome `{required_outcome}` for applicable semantic scenario `{id}`"
                    ));
                }
                if *actual != SemanticOutcome::Passed {
                    return Err(format!(
                        "applicable semantic scenario `{id}` reported `{actual}`, expected `passed`"
                    ));
                }
                for row in &validated.index_rows {
                    passed_rows.insert(row.clone());
                }
            }
            Some(expected_non_exec) => {
                // Ineligible scenario: manifest must require the exact
                // non-executable outcome (never an ineligible required pass),
                // and report must match it.
                if *required_outcome != expected_non_exec {
                    return Err(format!(
                        "manifest outcome `{required_outcome}` for ineligible semantic scenario `{id}` disagrees with independently classified `{expected_non_exec}`"
                    ));
                }
                if *actual != expected_non_exec {
                    return Err(format!(
                        "semantic outcome mismatch for `{id}`: got `{actual}`, expected `{expected_non_exec}`"
                    ));
                }
            }
        }

        if actual != required_outcome {
            return Err(format!(
                "semantic outcome mismatch for `{id}`: got `{actual}`, required `{required_outcome}`"
            ));
        }
        let ledger_entry = report
            .ledger
            .entries
            .get(id)
            .ok_or_else(|| format!("ledger missing semantic scenario `{id}`"))?;
        if ledger_entry.disposition != Disposition::Semantic(actual.clone()) {
            return Err(format!(
                "ledger disposition for `{id}` disagrees with semantic report"
            ));
        }
    }

    // Require `executed_ids` to equal the exact set eligible for execution
    // (no unexecuted passes, no bogus ids, no ABI / later / unsupported / skipped ids).
    if report.executed_ids != expected_eligible_ids {
        let unexpected: Vec<&str> = report
            .executed_ids
            .difference(&expected_eligible_ids)
            .map(String::as_str)
            .collect();
        let missing: Vec<&str> = expected_eligible_ids
            .difference(&report.executed_ids)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "executed_ids mismatch: unexpected={unexpected:?}, missing={missing:?}"
        ));
    }

    // Static B0 semantic profile rule: only B0 may permit zero executed ops /
    // empty applicable rows when it has no required ops, and `op.library.version`
    // must be enforced as `later`.
    if manifest.step == "B0" {
        if report.semantic_report.get("op.library.version") != Some(&SemanticOutcome::Later)
            || manifest
                .required_semantic_outcomes
                .get("op.library.version")
                != Some(&SemanticOutcome::Later)
        {
            return Err(
                "B0 semantic profile must enforce `op.library.version` as `later`".to_owned(),
            );
        }
        if (manifest.row_partition.applicable_rows.is_empty() || report.executed_ids.is_empty())
            && !(manifest.allow_b0_empty_applicable_rows && expected_eligible_ids.is_empty())
        {
            return Err(
                "empty applicable scope: B0 empty scope requires allow_b0_empty_applicable_rows and zero required ops"
                    .to_owned(),
            );
        }
    } else {
        if manifest.allow_b0_empty_applicable_rows {
            return Err(format!(
                "allow_b0_empty_applicable_rows is permitted only at step B0, not `{}`",
                manifest.step
            ));
        }
        if manifest.row_partition.applicable_rows.is_empty() {
            return Err(
                "empty applicable scope: manifest requires at least one applicable row".to_owned(),
            );
        }
        if report.executed_ids.is_empty() {
            return Err(format!(
                "zero executed semantic ops is permitted only for the static B0 profile, not `{}`",
                manifest.step
            ));
        }
    }

    // Exhaustive, disjoint index row partition verification:
    // 1. No duplicates within any bucket, no overlap across buckets, no unknown rows.
    let mut seen_rows: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut check_bucket = |bucket_name: &'static str,
                            rows: &[String]|
     -> Result<BTreeSet<String>, String> {
        let mut bucket_set = BTreeSet::new();
        for row in rows {
            if !bucket_set.insert(row.clone()) {
                return Err(format!("duplicate index row `{row}` in `{bucket_name}`"));
            }
            if !suite.index_rows.contains(row) {
                return Err(format!(
                    "unknown index row `{row}` in `{bucket_name}` (does not exist in index.txt)"
                ));
            }
            if let Some(previous) = seen_rows.insert(row.clone(), bucket_name) {
                return Err(format!(
                    "overlapping index row `{row}` listed in both `{previous}` and `{bucket_name}`"
                ));
            }
        }
        Ok(bucket_set)
    };

    let manifest_applicable =
        check_bucket("applicable_rows", &manifest.row_partition.applicable_rows)?;
    let manifest_outside = check_bucket("outside_rows", &manifest.row_partition.outside_rows)?;
    let manifest_pending = check_bucket("pending_rows", &manifest.row_partition.pending_rows)?;
    let manifest_abi_only = check_bucket("abi_only_rows", &manifest.row_partition.abi_only_rows)?;

    let mut manifest_ineligible: BTreeMap<String, IneligibleRowDetail> = BTreeMap::new();
    for (row, detail) in &manifest.row_partition.ineligible_semantic_rows {
        if detail.reasons.is_empty() {
            return Err(format!(
                "ineligible semantic row `{row}` must carry at least one reason"
            ));
        }
        if manifest_ineligible.contains_key(row) {
            return Err(format!(
                "duplicate index row `{row}` in `ineligible_semantic_rows`"
            ));
        }
        if !suite.index_rows.contains(row) {
            return Err(format!(
                "unknown index row `{row}` in `ineligible_semantic_rows` (does not exist in index.txt)"
            ));
        }
        if let Some(previous) = seen_rows.insert(row.clone(), "ineligible_semantic_rows") {
            return Err(format!(
                "overlapping index row `{row}` listed in both `{previous}` and `ineligible_semantic_rows`"
            ));
        }
        manifest_ineligible.insert(row.clone(), detail.clone());
    }

    // 2. Exhaustiveness: every row in index.txt must appear in the partition.
    let omitted: Vec<&str> = suite
        .index_rows
        .iter()
        .filter(|row| !seen_rows.contains_key(row.as_str()))
        .map(String::as_str)
        .collect();
    if !omitted.is_empty() {
        return Err(format!(
            "omitted index rows from manifest row partition: {omitted:?}"
        ));
    }

    // 3. Exact agreement with the independently derived partition from the
    // validated suite and config (prevents silently omitting applicable rows
    // like `staged claims`, misclassifying mixed/outside/pending/ABI-only rows,
    // fabricating reasons, or counting an ABI call as semantic).
    let expected_partition = derive_index_row_partition(suite, &expected_config)?;
    let expected_applicable: BTreeSet<String> =
        expected_partition.applicable_rows.into_iter().collect();
    let expected_outside: BTreeSet<String> = expected_partition.outside_rows.into_iter().collect();
    let expected_pending: BTreeSet<String> = expected_partition.pending_rows.into_iter().collect();
    let expected_abi_only: BTreeSet<String> =
        expected_partition.abi_only_rows.into_iter().collect();
    let expected_ineligible: BTreeMap<String, IneligibleRowDetail> = expected_partition
        .ineligible_semantic_rows
        .into_iter()
        .collect();

    if manifest_applicable != expected_applicable {
        let missing: Vec<&str> = expected_applicable
            .difference(&manifest_applicable)
            .map(String::as_str)
            .collect();
        let extra: Vec<&str> = manifest_applicable
            .difference(&expected_applicable)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "applicable rows mismatch against independently derived suite scope: missing={missing:?}, extra={extra:?}"
        ));
    }
    if passed_rows != expected_applicable {
        let uncovered: Vec<&str> = expected_applicable
            .difference(&passed_rows)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "applicable rows lack passing semantic-layer coverage: {uncovered:?}"
        ));
    }
    if manifest_outside != expected_outside {
        return Err(format!(
            "outside_rows mismatch: manifest={manifest_outside:?}, expected={expected_outside:?}"
        ));
    }
    if manifest_pending != expected_pending {
        return Err(format!(
            "pending_rows mismatch: manifest={manifest_pending:?}, expected={expected_pending:?}"
        ));
    }
    if manifest_abi_only != expected_abi_only {
        return Err(format!(
            "abi_only_rows mismatch: manifest={manifest_abi_only:?}, expected={expected_abi_only:?}"
        ));
    }
    if manifest_ineligible != expected_ineligible {
        return Err(format!(
            "ineligible_semantic_rows mismatch: manifest={manifest_ineligible:?}, expected={expected_ineligible:?}"
        ));
    }

    // Step B4 (and later) explicitly requires BOTH:
    // 1. the `cluster` feature offered (not absent), and
    // 2. passing semantic-layer coverage for the `cluster client` index row,
    // even if a narrow fixture omits either requirement.
    if expected_config.step >= 4 {
        if !expected_config.offered.contains("cluster")
            || report.absent_features.contains("cluster")
        {
            return Err(
                "step B4 requires the `cluster` feature to be offered (not absent)".to_owned(),
            );
        }
        if !passed_rows.contains("cluster client") {
            return Err(
                "step B4 requires passing semantic-layer coverage for `cluster client` (no passing semantic-layer scenario)"
                    .to_owned(),
            );
        }
    }

    Ok(())
}
