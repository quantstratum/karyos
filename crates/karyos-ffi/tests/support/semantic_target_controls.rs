// SPDX-License-Identifier: Apache-2.0

//! The controls of the semantic target ledger (`conformance/FORMAT.md`,
//! Semantic target ledger; ADR-0139, Negative controls; karyos#1475): one
//! failing case at least for each error of the runner and of the gate, and
//! the cases that must raise none.
//!
//! They run over the tree's own suite as if a release were tagged at it,
//! with the fixture manifest and SPEC of `../fixtures/`. They test the
//! contract. None is a conformance run or a binding's evidence.

use std::collections::BTreeMap;

use super::handler::Fault;
use super::semantic_harness::{
    SemanticOutcome, ValidatedScenario, ValidatedSuite, execute_via_reference_adapter,
    execute_with_fault, live_binary_target,
};
use super::semantic_target::{
    BindingSpec, Claim, Contract, Driver, Features, GateInputs, HEADER_SOURCE, Linked, MARKER, Pin,
    RELEASED_SOURCES, Release, Run, RunInputs, TargetError, VERSION_SOURCE, Verdict, check_totals,
    contract_of, gate, gate_drivers, run_target, semantic_plan,
};
use super::sha256;
use crate::{FEATURES, STEPS, root, statuses, suite_identity};

/// The release the tree's suite is taken to be tagged at: none that exists.
const RELEASE: &str = "0.0.0-fixture.1";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const OUTSIDE_TESTS: &str = "crates/karyos-ffi/src/abi/tests.rs";

/// The behaviours of a poll's handler, with their row and the step they are
/// due from. The scenario of each is `op.` and that id.
const HANDLERS: [(&str, &str, &str); 6] = [
    ("subscription.handler.reentrant", "reentrant poll", "B1"),
    ("cluster.handler.reentrant", "reentrant poll", "B4"),
    (
        "subscription.handler.failure",
        "bounded poll stops on callback failure",
        "B1",
    ),
    (
        "cluster.handler.failure",
        "bounded poll stops on callback failure",
        "B4",
    ),
    (
        "subscription.handler.thread",
        "poll handler on the calling thread",
        "B1",
    ),
    (
        "cluster.handler.thread",
        "poll handler on the calling thread",
        "B4",
    ),
];

/// Every input of a run and of the gate, which a control breaks one of.
#[derive(Clone)]
struct Fixture {
    release: Release,
    pin: Pin,
    linked: Linked,
    claim: Claim,
    offered: Vec<&'static str>,
    /// The provisioning of each offered feature, and the reason of each
    /// absent one.
    provisioning: &'static str,
    reason: &'static str,
    /// The manifest's text with its placeholders.
    manifest: Option<String>,
    spec: BindingSpec,
}

fn driver(kind: &str) -> Driver {
    Driver {
        kind: kind.to_owned(),
        revision: format!("{kind}-revision"),
        artifact: sha256::hex(kind.as_bytes()),
    }
}

impl Fixture {
    /// The tree's suite and sources as a tagged release, at `step`. The
    /// features the fixture binding ships at that step are offered.
    fn at(step: &str) -> Self {
        let tag = format!("v{RELEASE}");
        let release = Release::load(&root(), Some(&tag), COMMIT).unwrap();
        let step = STEPS.iter().position(|known| *known == step).unwrap();
        let mut fixture = Self {
            pin: Pin {
                tag: Some(tag),
                commit: COMMIT.to_owned(),
                core_release: RELEASE.to_owned(),
                protocol: 1,
                suite: String::new(),
                sources: BTreeMap::new(),
                manifest: None,
            },
            linked: Linked {
                core_release: RELEASE.to_owned(),
                protocol: 1,
                abi: release.declared_abi().unwrap(),
            },
            claim: Claim {
                step,
                binding: "fixture binding".to_owned(),
                revision: "fixture-build-1".to_owned(),
                platform: std::env::consts::OS.to_owned(),
                driver: driver("released"),
                as_pass: false,
            },
            offered: match step {
                0 => Vec::new(),
                1..4 => vec!["poll-handler"],
                _ => vec!["cluster", "cluster-poll-handler", "poll-handler"],
            },
            provisioning: "transport neutral",
            reason: "the fixture lacks it",
            manifest: Some(include_str!("../fixtures/semantic-manifest.txt").to_owned()),
            spec: BindingSpec {
                path: "fixtures/semantic-binding-spec.md".to_owned(),
                revision: "fixture-1".to_owned(),
                text: include_str!("../fixtures/semantic-binding-spec.md").to_owned(),
            },
            release,
        };
        fixture.pin_all();
        fixture
    }

    /// The same, over a suite that holds no scenario with a handler, as the
    /// ones released before karyos#1475: the row that has nothing else is
    /// pending, and the six behaviours are uncovered.
    fn without_handlers_at(step: &str) -> Self {
        let mut fixture = Self::at(step);
        for (behaviour, row, _) in HANDLERS {
            let id = format!("op.{behaviour}");
            let path = format!("scenarios/{}.kcs", id.replace('.', "-"));
            fixture.release.suite.retain(|(known, _)| *known != path);
            fixture.edit_index(|index| swap(&index, &format!(" {id}"), ""));
            fixture.edit_manifest(|text| {
                let text = swap(
                    &text,
                    &format!("scenario id={id} covers=\"{behaviour}\"\n"),
                    "",
                );
                let of_row = line(&text, &format!("row name=\"{row}\" ")).to_owned();
                let without = swap(&of_row, &id, "")
                    .replace(" \" behaviours", "\" behaviours")
                    .replace("scenarios=\" ", "scenarios=\"")
                    .replace("  ", " ")
                    .replace("scenarios=\"\"", "pending=1475");
                let text = swap(&text, &of_row, &without);
                swap(
                    &text,
                    &format!("scenarios=\"{id}\""),
                    "uncovered=\"no op takes a handler\"",
                )
            });
        }
        let row = "poll handler on the calling thread:";
        fixture.edit_index(|index| {
            swap(
                &index,
                &format!("{row}\n"),
                &format!("{row} pending issue 1475 no op takes a handler\n"),
            )
        });
        fixture.pin_all();
        fixture
    }

    /// Pins what the fixture now holds, as a review of it would.
    fn pin_all(&mut self) {
        self.pin.suite = self.suite_hash();
        self.pin.sources = self
            .release
            .sources
            .iter()
            .filter(|(path, _)| {
                [HEADER_SOURCE, VERSION_SOURCE].contains(&path.as_str())
                    || path.starts_with(RELEASED_SOURCES)
            })
            .map(|(path, bytes)| (path.clone(), sha256::hex(bytes)))
            .collect();
        self.pin.manifest = self.manifest_bytes().map(|bytes| sha256::hex(&bytes));
    }

    fn suite_hash(&self) -> String {
        let mut files = self.release.suite.clone();
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        suite_identity(&files)
    }

    fn manifest_bytes(&self) -> Option<Vec<u8>> {
        self.manifest.as_ref().map(|text| {
            text.replace("@suite@", &self.pin.suite)
                .replace("@core@", &self.pin.core_release)
                .replace("@protocol@", &self.pin.protocol.to_string())
                .replace("@platform@", std::env::consts::OS)
                .into_bytes()
        })
    }

    fn edit_file(&mut self, path: &str, edit: impl FnOnce(String) -> String) {
        let (_, bytes) = self
            .release
            .suite
            .iter_mut()
            .find(|(known, _)| known == path)
            .unwrap_or_else(|| panic!("no {path}"));
        *bytes = edit(String::from_utf8(bytes.clone()).unwrap()).into_bytes();
    }

    fn edit_index(&mut self, edit: impl FnOnce(String) -> String) {
        self.edit_file("index.txt", edit);
    }

    fn edit_manifest(&mut self, edit: impl FnOnce(String) -> String) {
        self.manifest = self.manifest.take().map(edit);
    }

    /// Replaces `from`, which the manifest holds once, and pins the result.
    fn with_manifest(mut self, from: &str, to: &str) -> Self {
        self.edit_manifest(|text| {
            assert_eq!(text.matches(from).count(), 1, "{from}");
            text.replace(from, to)
        });
        self.pin_all();
        self
    }

    fn features(&self) -> Features {
        let offered = |name: &str| self.offered.contains(&name);
        Features::new(
            FEATURES
                .iter()
                .filter(|name| offered(name))
                .map(|name| ((*name).to_owned(), self.provisioning.to_owned()))
                .collect(),
            FEATURES
                .iter()
                .filter(|name| !offered(name))
                .map(|name| ((*name).to_owned(), self.reason.to_owned()))
                .collect(),
        )
        .unwrap()
    }

    fn run_with(
        &self,
        plan: fn(&ValidatedSuite) -> Vec<String>,
        execute: impl FnMut(&ValidatedScenario) -> SemanticOutcome,
    ) -> Run {
        let (features, manifest) = (self.features(), self.manifest_bytes());
        run_target(
            &RunInputs {
                release: &self.release,
                pin: &self.pin,
                linked: &self.linked,
                claim: &self.claim,
                features: &features,
                manifest: manifest.as_deref(),
                plan,
            },
            execute,
        )
    }

    /// A run in which every executed scenario passes.
    fn run(&self) -> Run {
        self.run_with(semantic_plan, |_| SemanticOutcome::Passed)
    }

    /// A run that a check before execution must end, with its error.
    fn refused(&self) -> TargetError {
        let run = self.run_with(semantic_plan, |entry| {
            panic!("executed {}", entry.scenario().id)
        });
        match run {
            Run::Refused(error) => error,
            other => panic!("not refused: {other:?}"),
        }
    }

    /// The gate over `evidence`, with every other input as pinned.
    fn gate(&self, evidence: &Evidence) -> Result<Verdict, TargetError> {
        let manifest = self.manifest_bytes();
        gate(&self.gate_inputs(evidence, manifest.as_deref()))
    }

    fn gate_inputs<'a>(
        &'a self,
        evidence: &'a Evidence,
        manifest: Option<&'a [u8]>,
    ) -> GateInputs<'a> {
        GateInputs {
            pin: &self.pin,
            claim: &self.claim,
            release: Some(&self.release),
            manifest,
            spec: Some(&self.spec),
            report: Some(evidence.report.as_bytes()),
            ledger: Some(evidence.ledger.as_bytes()),
        }
    }
}

/// What a complete run leaves for the gate.
#[derive(Clone, Debug)]
struct Evidence {
    report: String,
    ledger: String,
    errors: Vec<TargetError>,
}

fn complete(run: Run) -> Evidence {
    match run {
        Run::Complete {
            report,
            ledger,
            errors,
        } => Evidence {
            report,
            ledger,
            errors,
        },
        other => panic!("not complete: {other:?}"),
    }
}

fn names(errors: &[TargetError]) -> Vec<&str> {
    errors.iter().map(|error| error.name).collect()
}

/// Replaces `from`, which `text` holds, once.
fn swap(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "no `{from}`");
    text.replacen(from, to, 1)
}

fn line<'a>(ledger: &'a str, start: &str) -> &'a str {
    ledger
        .lines()
        .find(|line| line.starts_with(start))
        .unwrap_or_else(|| panic!("no `{start}`"))
}

fn flip_a_byte(bytes: &mut [u8]) {
    let last = bytes.last_mut().unwrap();
    *last ^= 1;
}

#[test]
fn the_ledger_marker_is_read_from_the_third_line_only() {
    let text = |lines: &[&str]| lines.join("\n");
    let (first, second) = ("<!-- SPDX -->", "<!-- conformance-formats: 1 2 -->");
    assert_eq!(
        contract_of(&text(&[first, second, MARKER, "# T"])),
        Ok(Contract::Held)
    );
    assert_eq!(
        contract_of(&text(&[first, second, "", "# T"])),
        Ok(Contract::Unextended)
    );
    // Prose that names the marker is no marker.
    let prose = format!("the line `{MARKER}`");
    assert_eq!(
        contract_of(&text(&[first, second, "", &prose])),
        Ok(Contract::Unextended)
    );
    let later = MARKER.replace(" 1 ", " 2 ");
    for broken in [
        text(&[first, second, "", MARKER]),
        text(&[first, second, MARKER, MARKER]),
        text(&[first, second, &later]),
        text(&[first, second, &format!("{MARKER} ")]),
        text(&[first, second, &format!("  {MARKER}")]),
        text(&[first, second, "", &format!("\t{MARKER}")]),
        text(&[first, second, "<!-- semantic-target-ledgr: 1 -->"]),
        text(&[first, second, "<!-- semantic_target_ledger: 1 -->"]),
        text(&[first, second, "<-- semantic-target-ledger: 1 -->"]),
        text(&[first, second, "semantic-target-ledger: 1"]),
        text(&[first, second, "", "<!-- semantic-target-ledgr: 1 -->"]),
        text(&[first, MARKER, second]),
        text(&[first, MARKER, "", "# T"]),
    ] {
        assert!(contract_of(&broken).is_err(), "{broken}");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_claim_is_covered_only_where_every_due_behaviour_passed() {
    for step in ["B1", "B4"] {
        let fixture = Fixture::at(step);
        let evidence = complete(fixture.run());
        assert_eq!(names(&evidence.errors), Vec::<&str>::new(), "{step}");
        assert_eq!(fixture.gate(&evidence), Ok(Verdict::Covered), "{step}");
        // One outcome line for each semantic scenario, none for a call.
        assert_eq!(evidence.report.lines().count(), 2 + 46);
        assert!(
            evidence
                .ledger
                .starts_with(&format!("ledger 1 step {step} mark none\n"))
        );
        line(
            &evidence.ledger,
            "scenario handle.double.close format 1 layer abi row \"double close\" outside-layer tied close.twice",
        );
        // Every source of the check, with its tag, commit and digest.
        for (path, digest) in &fixture.pin.sources {
            assert!(
                evidence.ledger.contains(&format!(
                    " {path} tag v{} commit {COMMIT} sha256 {digest}",
                    fixture.pin.core_release
                )),
                "{path}"
            );
        }
    }
}

/// The reference adapter over the real scenarios: the Cluster counterparts
/// and the handler scenarios run at B4, and nothing due is uncovered.
#[test]
#[cfg_attr(miri, ignore = "runs the semantic adapter, which Miri forbids")]
fn the_suite_covers_every_cluster_and_every_handler_behaviour() {
    let fixture = Fixture::at("B4");
    let (statuses, live) = (statuses(), live_binary_target().unwrap());
    let mut executed = Vec::new();
    let evidence = complete(fixture.run_with(semantic_plan, |entry| {
        executed.push(entry.scenario().id.clone());
        execute_via_reference_adapter(entry, &statuses, &live)
    }));
    let clustered = executed.iter().filter(|id| id.starts_with("op.cluster."));
    assert_eq!(clustered.count(), 11);
    assert_eq!(names(&evidence.errors), Vec::<&str>::new());
    for (behaviour, ..) in HANDLERS {
        assert!(executed.contains(&format!("op.{behaviour}")), "{behaviour}");
        let entry = line(&evidence.ledger, &format!("behaviour {behaviour} "));
        assert!(entry.contains(" state due covered"), "{entry}");
    }
    assert_eq!(fixture.gate(&evidence), Ok(Verdict::Covered));
}

/// Control 1.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn an_outcome_line_for_a_call_scenario_fails_the_layer_check() {
    let fixture = Fixture::at("B1");
    let refused = |plan| match fixture.run_with(plan, |_| panic!("executed")) {
        Run::Refused(error) => error.name,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        refused(|suite| {
            let all = suite.scenarios().iter();
            all.map(|entry| entry.scenario().id.clone()).collect()
        }),
        "layer"
    );
    assert_eq!(refused(|suite| semantic_plan(suite).split_off(1)), "layer");
    // The gate finds the same line in a report.
    for outcome in ["passed", "skipped", "later", "unsupported cluster"] {
        let mut evidence = complete(fixture.run());
        evidence
            .report
            .push_str(&format!("cluster.double.close {outcome}\n"));
        assert_eq!(fixture.gate(&evidence).unwrap_err().name, "layer");
    }
}

/// Control 2, and the checks around it.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn files_outside_the_layer_are_validated_all_the_same() {
    let mut fixture = Fixture::at("B1");
    fixture.edit_file("scenarios/handle-double-close.kcs", |text| {
        swap(&text, "call karyos_driver_close", "call karyos_driver_shut")
    });
    // Unpinned, the change is a suite file's.
    assert_eq!(fixture.refused().name, "suite-file");
    fixture.pin_all();
    let error = fixture.refused();
    assert_eq!(error.name, "parse");
    assert!(
        error.detail.contains("handle-double-close.kcs:"),
        "{error:?}"
    );

    let mut fixture = Fixture::at("B1");
    fixture
        .release
        .suite
        .push(("scenarios/notes.txt".to_owned(), Vec::new()));
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "suite-file");

    let mut fixture = Fixture::at("B1");
    fixture.edit_index(|index| swap(&index, "abi version: abi.version ", "abi version: "));
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "index");
}

/// Control 3.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_manifest_that_is_not_the_suites_ends_the_run() {
    let mut fixture = Fixture::at("B1");
    fixture.edit_index(|index| index + "new row: pending issue 1475 no scenario yet\n");
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "manifest-drift");

    let mut fixture = Fixture::at("B1");
    fixture.edit_manifest(|text| swap(&text, "was reviewed for none", "was reviewed for nine"));
    assert_eq!(fixture.refused().name, "manifest-pin");

    let mut fixture = Fixture::at("B1");
    fixture.manifest = None;
    assert_eq!(fixture.refused().name, "manifest-missing");
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "manifest-missing");

    // Another target, platform, or a step the manifest does not name.
    for (from, to) in [
        ("suite=@suite@", "suite=0"),
        ("core=@core@", "core=9.9.9"),
        ("protocol=@protocol@", "protocol=0"),
        ("platform=@platform@", "platform=plan9"),
    ] {
        let fixture = Fixture::at("B1").with_manifest(from, to);
        assert_eq!(fixture.refused().name, "manifest-drift", "{to}");
    }
    assert_eq!(Fixture::at("B5").refused().name, "manifest-drift");

    let scenario = "scenario id=op.use.after.close covers=\"closed.refused\"\n";
    let call = "scenario id=handle.double.close tied=\"close.twice\"\n";
    let twice = |entry: &str| entry.repeat(2);
    for (what, from, to) in [
        (
            "empty",
            call,
            "scenario id=handle.double.close tied=\"\"\n".to_owned(),
        ),
        (
            "empty reason",
            "none=\"the fixture binding hands out no fragment pointer\"",
            "none=\" \"".to_owned(),
        ),
        (
            "unknown keyword",
            call,
            format!("{call}waiver id=close.twice\n"),
        ),
        (
            "unknown disposition",
            call,
            "scenario id=handle.double.close waived=\"yes\"\n".to_owned(),
        ),
        (
            "unknown behaviour",
            call,
            "scenario id=handle.double.close tied=\"close.thrice\"\n".to_owned(),
        ),
        (
            "behaviour of another row",
            call,
            "scenario id=handle.double.close tied=\"closed.refused\"\n".to_owned(),
        ),
        ("duplicated", call, twice(call)),
        (
            "two dispositions",
            call,
            "scenario id=handle.double.close tied=\"close.twice\" abi-only=\"C\"\n".to_owned(),
        ),
        (
            "a scenario twice for a behaviour",
            "scenarios=\"op.use.after.close\"",
            "scenarios=\"op.use.after.close op.use.after.close\"".to_owned(),
        ),
        (
            "semantic scenario without an entry",
            scenario,
            String::new(),
        ),
        (
            "semantic scenario mapped to nothing",
            scenario,
            "scenario id=op.use.after.close abi-only=\"C\"\n".to_owned(),
        ),
        ("ABI scenario without a disposition", call, String::new()),
        (
            "ABI scenario that covers",
            call,
            "scenario id=handle.double.close covers=\"close.twice\"\n".to_owned(),
        ),
        (
            "feature without an entry",
            "feature name=tai-clock absent=\"section 5\"\n",
            String::new(),
        ),
        (
            "absence without a clause",
            "feature name=tai-clock absent=\"section 5\"\n",
            "feature name=tai-clock\n".to_owned(),
        ),
    ] {
        let fixture = Fixture::at("B1").with_manifest(from, &to);
        assert_eq!(fixture.refused().name, "manifest-entry", "{what}");
    }
    let mut fixture = Fixture::at("B1");
    fixture.edit_manifest(|text| text.replace("manifest 1\n", "manifest 2\n"));
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "manifest-entry");
}

/// Control 3, what each entry repeats of the index, and its layer.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_row_and_a_scenario_are_repeated_as_the_suite_has_them() {
    let refused = |from: &str, to: &str| {
        Fixture::without_handlers_at("B1")
            .with_manifest(from, to)
            .refused()
    };
    // Another order, another issue, another test, another kind.
    for (from, to) in [
        (
            "scenarios=\"abi.version op.library.version\"",
            "scenarios=\"op.library.version abi.version\"",
        ),
        ("pending=1475", "pending=1474"),
        (
            "outside=\"src/abi/tests.rs a_sub",
            "outside=\"src/abi/tests.rs another_sub",
        ),
        ("pending=1475", "outside=\"src/abi/tests.rs a_test\""),
    ] {
        let error = refused(from, to);
        assert_eq!(error.name, "manifest-drift", "{to}: {error:?}");
        assert!(error.detail.contains("in the index, not as"), "{error:?}");
    }

    // Entries that agree with each other and not with the layer.
    let covers = Fixture::at("B1")
        .with_manifest(
            "scenarios=\"op.double.close\"",
            "scenarios=\"op.double.close handle.double.close\"",
        )
        .with_manifest(
            "scenario id=handle.double.close tied=",
            "scenario id=handle.double.close covers=",
        );
    let put_aside = |entry: &str| {
        Fixture::at("B1")
            .with_manifest("scenarios=\"op.double.close\"", "uncovered=\"no scenario\"")
            .with_manifest("scenario id=op.double.close covers=\"close.twice\"", entry)
    };
    for (fixture, detail) in [
        (covers, "`handle.double.close` has no disposition"),
        (
            put_aside("scenario id=op.double.close tied=\"close.twice\""),
            "`op.double.close` covers no behaviour",
        ),
        (
            put_aside("scenario id=op.double.close abi-only=\"C\""),
            "`op.double.close` covers no behaviour",
        ),
    ] {
        let error = fixture.refused();
        assert_eq!(error.name, "manifest-entry");
        assert!(error.detail.contains(detail), "{error:?}");
    }
}

/// Control 4: the double close row passes a semantic scenario, and the
/// Cluster behaviour of the same row has none.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_passing_scenario_covers_no_other_behaviour_of_its_row() {
    let mut fixture = Fixture::at("B4");
    let id = "op.cluster.double.close";
    fixture
        .release
        .suite
        .retain(|(path, _)| path != "scenarios/op-cluster-double-close.kcs");
    fixture.edit_index(|index| swap(&index, &format!(" {id}"), ""));
    fixture.edit_manifest(|text| {
        let text = swap(&text, &format!(" {id}\""), "\"");
        let text = swap(
            &text,
            &format!("scenarios=\"{id}\""),
            "uncovered=\"no counterpart\"",
        );
        swap(
            &text,
            &format!("scenario id={id} covers=\"cluster.close.twice\"\n"),
            "",
        )
    });
    fixture.pin_all();
    let evidence = complete(fixture.run());
    assert_eq!(names(&evidence.errors), ["uncovered-obligation"]);
    assert_eq!(evidence.errors[0].detail, "cluster.close.twice");
    assert!(evidence.report.contains("\nop.double.close passed\n"));
    assert!(line(&evidence.ledger, "behaviour close.twice ").contains(" state due covered"));
    assert!(
        line(&evidence.ledger, "behaviour cluster.close.twice ").contains(" state due uncovered")
    );
    assert_eq!(
        fixture.gate(&evidence).unwrap_err().name,
        "uncovered-obligation"
    );
}

/// Rule 7: a behaviour needs every scenario mapped to it to pass, and one
/// that reports `later`, `skipped` or `unsupported` leaves it uncovered.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_due_behaviour_needs_every_scenario_of_its_own_to_pass() {
    let uncovered = |fixture: &Fixture, behaviour: &str, outcome: &str| {
        let evidence = complete(fixture.run());
        assert!(
            evidence.report.contains(&format!("\n{outcome}\n")),
            "{outcome}"
        );
        assert_eq!(
            names(&evidence.errors),
            ["uncovered-obligation"],
            "{outcome}"
        );
        assert_eq!(evidence.errors[0].detail, behaviour, "{outcome}");
        assert!(
            line(&evidence.ledger, &format!("behaviour {behaviour} "))
                .contains(" state due uncovered")
        );
        assert_eq!(
            fixture.gate(&evidence).unwrap_err().name,
            "uncovered-obligation"
        );
    };
    // Two scenarios: op.double.close passes and op.conflated does not run.
    let two = Fixture::at("B1")
        .with_manifest(
            "scenarios=\"op.double.close\"",
            "scenarios=\"op.double.close op.conflated\"",
        )
        .with_manifest(
            "scenario id=op.conflated covers=\"conflated.close.twice\"",
            "scenario id=op.conflated covers=\"conflated.close.twice close.twice\"",
        );
    assert!(
        complete(two.run())
            .report
            .contains("\nop.double.close passed\n")
    );
    uncovered(&two, "close.twice", "op.conflated unsupported conflation");

    // Owed at B1, with one scenario, which is since B2.
    let later = Fixture::at("B1").with_manifest(
        "behaviour id=clock.monotonic.held row=\"clocks\" step=B2",
        "behaviour id=clock.monotonic.held row=\"clocks\" step=B1",
    );
    uncovered(&later, "clock.monotonic.held", "op.clock.monotonic later");

    // Owed whatever the features, with one scenario, which needs one.
    let unsupported = Fixture::at("B1").with_manifest(
        "features=\"embedded-driver conflation\" absence=\"section 5\" scenarios=\"op.conflated\"",
        "features=none scenarios=\"op.conflated\"",
    );
    uncovered(
        &unsupported,
        "conflated.close.twice",
        "op.conflated unsupported conflation",
    );

    // One scenario, for an ABI version the pinned release does not have.
    let mut skipped = Fixture::at("B1");
    skipped.edit_file("scenarios/op-double-close.kcs", |text| {
        swap(&text, "\nabi 0.1\n", "\nabi 0.2\n")
    });
    skipped.pin_all();
    uncovered(&skipped, "close.twice", "op.double.close skipped");
}

/// Control 5.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_dropped_entry_or_an_altered_total_fails_the_totals() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    let ledger = &evidence.ledger;
    check_totals(ledger).unwrap();
    let dropped = |start: &str| swap(ledger, &format!("{}\n", line(ledger, start)), "");
    let totals = line(ledger, "totals ");
    let passed = totals
        .split(" passed ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    for broken in [
        dropped("scenario op.double.close "),
        dropped("scenario handle.double.close "),
        dropped("totals "),
        swap(ledger, "totals scenarios ", "totals scenarios 1"),
        swap(
            ledger,
            &format!(" passed {passed} failed 0"),
            &format!(" passed {passed} failed 1"),
        ),
    ] {
        assert!(check_totals(&broken).is_err());
        let altered = Evidence {
            ledger: broken,
            ..evidence.clone()
        };
        assert_eq!(fixture.gate(&altered).unwrap_err().name, "totals");
    }
    // An altered count that check 10 does not sum is still a difference.
    let altered = Evidence {
        ledger: swap(ledger, " uncovered 0\n", " uncovered 1\n"),
        ..evidence.clone()
    };
    assert_eq!(fixture.gate(&altered).unwrap_err().name, "ledger");
}

/// Control 6, at B0.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_b0_run_is_static_validation_and_nothing_more() {
    let mut fixture = Fixture::at("B0");
    for with_manifest in [true, false] {
        if !with_manifest {
            fixture.manifest = None;
            fixture.pin_all();
        }
        let evidence = complete(fixture.run_with(semantic_plan, |_| panic!("executed at B0")));
        assert_eq!(names(&evidence.errors), Vec::<&str>::new());
        assert!(
            evidence
                .ledger
                .starts_with("ledger 1 step B0 mark static-validation\n")
        );
        assert!(evidence.report.contains("\nop.library.version later\n"));
        assert_eq!(
            evidence.ledger.contains(" manifest absent\n"),
            !with_manifest
        );
        assert!(line(&evidence.ledger, "totals ").contains(" covered 0 "));
        assert_eq!(fixture.gate(&evidence), Ok(Verdict::StaticValidation));
        // The same ledger supports no step claim.
        let mut claimed = Fixture::at("B1");
        claimed.claim.step = 1;
        assert_eq!(claimed.gate(&evidence).unwrap_err().name, "static-only");
    }

    let mut fixture = Fixture::at("B0");
    fixture.claim.as_pass = true;
    let evidence = complete(fixture.run());
    assert_eq!(names(&evidence.errors), ["static-only"]);
    assert_eq!(fixture.gate(&evidence).unwrap_err().name, "static-only");

    let fixture = Fixture::at("B0").with_manifest(
        "behaviour id=closed.refused row=\"use after close\" step=B1",
        "behaviour id=closed.refused row=\"use after close\" step=B0",
    );
    let evidence = complete(fixture.run());
    assert_eq!(names(&evidence.errors), ["static-only"]);

    // A semantic scenario that B0 requires, which nothing here executes.
    let mut fixture = Fixture::at("B0");
    fixture.manifest = None;
    fixture.edit_file("scenarios/op-use-after-close.kcs", |text| {
        swap(&text, "since B1", "since B0")
    });
    fixture.pin_all();
    let evidence = complete(fixture.run_with(semantic_plan, |_| panic!("executed at B0")));
    // Left unrun, it is also missing from the totals, which check 10 records.
    assert_eq!(names(&evidence.errors), ["static-only", "totals"]);
    assert!(evidence.errors[0].detail.contains("op.use.after.close"));
    assert_eq!(fixture.gate(&evidence).unwrap_err().name, "static-only");
}

/// Control 6 from B1, and the order of the failures.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_step_that_executes_nothing_or_fails_is_no_claim() {
    let mut fixture = Fixture::at("B1");
    let paths: Vec<String> = fixture
        .release
        .suite
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    for path in paths.iter().filter(|path| path.starts_with("scenarios/")) {
        fixture.edit_file(path, |text| {
            if text.contains("\nop ") {
                text.replace("since B0\n", "since B2\n")
                    .replace("since B1\n", "since B2\n")
            } else {
                text
            }
        });
    }
    fixture.pin_all();
    let evidence = complete(fixture.run_with(semantic_plan, |_| panic!("nothing runs")));
    assert_eq!(
        names(&evidence.errors),
        ["empty-step", "uncovered-obligation"]
    );
    assert_eq!(fixture.gate(&evidence).unwrap_err().name, "empty-step");

    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run_with(semantic_plan, |entry| {
        if entry.scenario().id == "op.double.close" {
            SemanticOutcome::Failed("a \"quoted\" # reason\nof two lines".to_owned())
        } else {
            SemanticOutcome::Passed
        }
    }));
    // The later failure is in the ledger beside the first.
    assert_eq!(names(&evidence.errors), ["failed", "uncovered-obligation"]);
    line(&evidence.ledger, "error failed ");
    line(
        &evidence.ledger,
        "error uncovered-obligation \"close.twice\"",
    );
    assert_eq!(fixture.gate(&evidence).unwrap_err().name, "failed");
}

/// The tree's suite as v0.1.0-alpha.8 is: no marker in its FORMAT.md, and
/// ABI 0.1.9 declared.
fn unextended_at(step: &str) -> Fixture {
    let mut fixture = Fixture::at(step);
    fixture.edit_file("FORMAT.md", |text| swap(&text, &format!("{MARKER}\n"), ""));
    let release = "0.1.0-alpha.8".to_owned();
    fixture.pin.tag = Some(format!("v{release}"));
    fixture.release.tag = fixture.pin.tag.clone();
    fixture.linked.core_release = release.clone();
    fixture.pin.core_release = release;
    fixture.pin_all();
    // None of the errors below may show: no check of them runs.
    fixture.linked.abi = [0, 1, 9];
    fixture.pin.sources.clear();
    fixture
}

/// Controls 7 and 15.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn an_unextended_release_is_judged_by_its_own_text_and_supports_no_claim() {
    // Its outcome line for a call scenario is judged by its released text.
    let report = "suite x\ncluster.double.close skipped\n";
    for step in ["B0", "B1", "B2", "B3", "B4", "B5"] {
        let mut fixture = unextended_at(step);
        assert_eq!(fixture.release.contract(), Ok(Contract::Unextended));
        fixture.claim.as_pass = true;
        for sidecar in [true, false] {
            if !sidecar {
                fixture.manifest = None;
                fixture.pin.manifest = None;
            }
            let run = fixture.run_with(
                |_| panic!("planned a line"),
                |entry| panic!("executed {}", entry.scenario().id),
            );
            assert!(matches!(run, Run::ReleasedText), "{run:?}");
            let manifest = fixture.manifest_bytes();
            let evidence = Evidence {
                report: report.to_owned(),
                ledger: "a sidecar".to_owned(),
                errors: Vec::new(),
            };
            let given = fixture.gate_inputs(&evidence, manifest.as_deref());
            let bare = GateInputs {
                manifest: None,
                spec: None,
                report: None,
                ledger: None,
                ..given
            };
            for inputs in [given, bare] {
                if step == "B0" {
                    assert_eq!(gate(&inputs), Ok(Verdict::ReleasedText));
                } else {
                    assert_eq!(gate(&inputs).unwrap_err().name, "diagnostic-only", "{step}");
                }
            }
        }
    }
}

/// One change to a fixture.
type Break = Box<dyn Fn(&mut Fixture)>;

/// A branch head, a working tree or a tag of another release is no pin
/// source, whatever its FORMAT.md holds.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn only_the_tagged_suite_of_a_release_is_a_pin_source() {
    let tag = |tag: Option<&str>| {
        let tag = tag.map(str::to_owned);
        move |fixture: &mut Fixture| {
            fixture.pin.tag = tag.clone();
            fixture.release.tag = tag.clone();
        }
    };
    let breaks: [Break; 5] = [
        Box::new(tag(None)),
        Box::new(tag(Some("v9.9.9"))),
        Box::new(|fixture| fixture.release.tag = None),
        Box::new(|fixture| fixture.release.commit = COMMIT.replace('0', "f")),
        // A commit has one spelling, in lower case.
        Box::new(|fixture| {
            fixture.pin.commit = COMMIT.to_uppercase();
            fixture.release.commit = fixture.pin.commit.clone();
        }),
    ];
    for break_it in breaks {
        for step in ["B0", "B1"] {
            let mut fixture = Fixture::at(step);
            let evidence = complete(fixture.run());
            break_it(&mut fixture);
            assert!(matches!(fixture.run(), Run::ReleasedText));
            match (step, fixture.gate(&evidence)) {
                ("B0", verdict) => assert_eq!(verdict, Ok(Verdict::ReleasedText)),
                (_, verdict) => assert_eq!(verdict.unwrap_err().name, "pin-source"),
            }
        }
    }
}

/// Control 8.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_gate_fails_without_any_one_of_its_inputs() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    let manifest = fixture.manifest_bytes();
    let given = fixture.gate_inputs(&evidence, manifest.as_deref());
    assert_eq!(gate(&given), Ok(Verdict::Covered));
    let unreadable: &[u8] = &[0xff, 0xfe];
    let unknown = evidence.ledger.replacen("ledger 1 ", "ledger 2 ", 1);
    for (what, inputs) in [
        (
            "suite",
            GateInputs {
                release: None,
                ..given
            },
        ),
        (
            "manifest",
            GateInputs {
                manifest: None,
                ..given
            },
        ),
        (
            "binding SPEC",
            GateInputs {
                spec: None,
                ..given
            },
        ),
        (
            "report",
            GateInputs {
                report: None,
                ..given
            },
        ),
        (
            "ledger",
            GateInputs {
                ledger: None,
                ..given
            },
        ),
        (
            "unreadable report",
            GateInputs {
                report: Some(unreadable),
                ..given
            },
        ),
        (
            "unreadable ledger",
            GateInputs {
                ledger: Some(unreadable),
                ..given
            },
        ),
        (
            "unknown ledger version",
            GateInputs {
                ledger: Some(unknown.as_bytes()),
                ..given
            },
        ),
    ] {
        assert_eq!(gate(&inputs).unwrap_err().name, "gate-input", "{what}");
    }
    for source in [HEADER_SOURCE, "crates/karyos-ffi/abi/released/0.1.7.txt"] {
        let mut without = fixture.clone();
        without.release.sources.remove(source).unwrap();
        assert_eq!(
            without.gate(&evidence).unwrap_err().name,
            "source-pin",
            "{source}"
        );
    }
    let mut without = fixture.clone();
    without.release.sources.remove(VERSION_SOURCE).unwrap();
    assert_eq!(without.gate(&evidence).unwrap_err().name, "pin-mismatch");
}

/// Control 8, the evidence that the manifest names.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_gate_checks_named_evidence_at_its_source() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    let test = "a_subscription_delivers_each_message_from_its_private_copy";
    let edits: [fn(&mut Fixture); 5] = [
        |fixture| {
            fixture.release.sources.remove(OUTSIDE_TESTS).unwrap();
        },
        // The name alone, in a comment or on a function that is no test.
        |fixture| {
            let text = b"// fn a_subscription_delivers_each_message_from_its_private_copy()\n";
            fixture
                .release
                .sources
                .insert(OUTSIDE_TESTS.to_owned(), text.to_vec());
        },
        |fixture| {
            let text = b"#[test]\nfn other() {\n}\nfn a_subscription_delivers_each_message_from_its_private_copy() {\n}\n";
            fixture
                .release
                .sources
                .insert(OUTSIDE_TESTS.to_owned(), text.to_vec());
        },
        |fixture| fixture.spec.text = swap(&fixture.spec.text, "| C-POLL-STOP |", "| C-POLL |"),
        |fixture| fixture.spec.revision = "fixture-2".to_owned(),
    ];
    for (at, edit) in edits.into_iter().enumerate() {
        let mut broken = fixture.clone();
        edit(&mut broken);
        assert_eq!(
            broken.gate(&evidence).unwrap_err().name,
            "evidence",
            "{at} {test}"
        );
    }
    let absent = fixture.clone().with_manifest(
        "feature name=tai-clock absent=\"section 5\"",
        "feature name=tai-clock absent=\"section 9\"",
    );
    // The clause of the absence and of the behaviour it gates are one.
    assert_eq!(absent.refused().name, "manifest-entry");
}

/// Control 9.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn no_result_is_borrowed() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    let gated = |report: String, ledger: String| {
        let altered = Evidence {
            report,
            ledger,
            errors: Vec::new(),
        };
        fixture.gate(&altered).unwrap_err().name
    };
    let (report, ledger) = (&evidence.report, &evidence.ledger);
    // A result of another step or runner, for a scenario this run gave none.
    let borrowed = swap(
        report,
        "op.clock.monotonic later",
        "op.clock.monotonic passed",
    );
    assert_eq!(gated(borrowed, ledger.clone()), "report");
    // A unit test's result as an outcome line, or as a scenario's outcome.
    let unit = format!("{report}abi::tests::a_poll_stops passed\n");
    assert_eq!(gated(unit, ledger.clone()), "layer");
    let evidenced = swap(
        report,
        "op.double.close passed",
        "op.double.close evidence src/abi/tests.rs",
    );
    assert_eq!(gated(evidenced, ledger.clone()), "report");
    // An ABI runner's report: another pinning line.
    let abi = swap(report, " core ", &format!(" header {COMMIT} core "));
    assert_eq!(gated(abi, ledger.clone()), "report");
    // A failure in the report that the ledger does not show.
    let failed = swap(
        report,
        "op.double.close passed",
        "op.double.close failed \"x\"",
    );
    assert_eq!(gated(failed, ledger.clone()), "ledger");

    // An uncovered obligation written down as covered.
    let fixture = Fixture::without_handlers_at("B1");
    let evidence = complete(fixture.run());
    let uncovered = line(&evidence.ledger, "behaviour subscription.handler.failure ");
    let covered = swap(uncovered, "due uncovered", "due covered");
    let altered = Evidence {
        ledger: swap(&evidence.ledger, uncovered, &covered),
        ..evidence.clone()
    };
    assert_eq!(fixture.gate(&altered).unwrap_err().name, "ledger");
}

/// Control 10: over a suite without the counterparts and the marker, as the
/// released ones are, a runner that drives the C ABI reports the eleven
/// Cluster scenarios under its ordinary rules.
#[test]
#[cfg_attr(miri, ignore = "runs the scenarios, which Miri forbids")]
fn the_abi_runners_rules_for_the_cluster_scenarios_are_unchanged() {
    use crate::{Outcome, Runner, run, scenarios};
    let statuses = statuses();
    let abi = (0, 1);
    let called: Vec<_> = scenarios()
        .into_iter()
        .filter(|scenario| {
            let step = &scenario.steps[0].function;
            scenario
                .steps
                .iter()
                .any(|step| step.function.starts_with("karyos_cluster_"))
                && step.starts_with("karyos_")
        })
        .collect();
    assert_eq!(called.len(), 11);
    let others: Vec<&str> = FEATURES
        .iter()
        .copied()
        .filter(|name| *name != "cluster")
        .collect();
    let offers = Runner::new(4, &["cluster"], &others);
    let lacks = Runner::new(4, &[], &FEATURES);
    for scenario in &called {
        assert_eq!(
            run(scenario, &statuses, abi, &offers),
            Outcome::Passed,
            "{}",
            scenario.id
        );
        assert_eq!(
            run(scenario, &statuses, abi, &lacks),
            Outcome::Unsupported("cluster".to_owned())
        );
        assert_eq!(run(scenario, &statuses, (0, 2), &offers), Outcome::Skipped);
    }
}

/// Control 11.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_changed_source_or_another_target_ends_the_run() {
    let fixture = Fixture::at("B1");
    let sources: Vec<String> = fixture.pin.sources.keys().cloned().collect();
    assert!(sources.len() >= 4, "{sources:?}");
    for path in &sources {
        let mut broken = fixture.clone();
        flip_a_byte(broken.release.sources.get_mut(path).unwrap());
        assert_eq!(broken.refused().name, "source-pin", "{path}");
        let mut unpinned = fixture.clone();
        unpinned.pin.sources.remove(path).unwrap();
        assert_eq!(unpinned.refused().name, "source-pin", "{path}");
    }
    let edits: [fn(&mut Fixture); 5] = [
        |fixture| fixture.linked.abi[2] += 1,
        |fixture| fixture.linked.protocol += 1,
        |fixture| fixture.linked.core_release.push('x'),
        |fixture| {
            fixture.release.sources.remove(VERSION_SOURCE).unwrap();
        },
        |fixture| {
            let twice = b"abi_version=0.1.10\nabi_version=0.1.9\n".to_vec();
            fixture
                .release
                .sources
                .insert(VERSION_SOURCE.to_owned(), twice);
        },
    ];
    for edit in edits {
        let mut broken = fixture.clone();
        edit(&mut broken);
        assert_eq!(broken.refused().name, "pin-mismatch");
    }
}

/// Control 12.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_callback_contract_is_never_put_aside() {
    for (id, behaviour) in [
        (
            "subscription.poll.reentrant",
            "subscription.handler.reentrant",
        ),
        ("subscription.poll.bounded", "subscription.handler.failure"),
        ("cluster.poll.reentrant", "cluster.handler.reentrant"),
        ("cluster.poll.bounded", "cluster.handler.failure"),
    ] {
        let fixture = Fixture::at("B1").with_manifest(
            &format!("scenario id={id} tied=\"{behaviour}\""),
            &format!("scenario id={id} abi-only=\"no callback here\""),
        );
        assert_eq!(fixture.refused().name, "manifest-entry", "{id}");
    }
    // A subscription ships at B1 with its handler, and the Cluster client at
    // B4 with its own: neither the client nor a handler is declared absent.
    for (step, feature) in [
        ("B1", "poll-handler"),
        ("B4", "poll-handler"),
        ("B4", "cluster-poll-handler"),
        ("B4", "cluster"),
    ] {
        let mut fixture = Fixture::at(step);
        fixture.offered.retain(|offered| *offered != feature);
        let error = fixture.refused();
        assert_eq!(error.name, "feature-provision", "{step} {feature}");
        assert!(error.detail.contains(&format!("`{feature}`")), "{error:?}");
    }
    // The limit of that check: a manifest that names no `ships` for a
    // handler says nothing of a binding that has one, and the gate covers
    // the run. The review of the manifest answers for it (FORMAT.md, A
    // shipped surface must name `ships`).
    for (step, feature) in [("B1", "poll-handler"), ("B4", "cluster-poll-handler")] {
        let mut fixture = Fixture::at(step).with_manifest(
            &format!("feature name={feature} ships={step} "),
            &format!("feature name={feature} "),
        );
        fixture.offered.retain(|offered| *offered != feature);
        let evidence = complete(fixture.run());
        assert_eq!(names(&evidence.errors), Vec::<&str>::new(), "{feature}");
        assert_eq!(fixture.gate(&evidence), Ok(Verdict::Covered), "{feature}");
    }
    // A feature whose absence no clause permits.
    let mut fixture = Fixture::at("B1");
    fixture.edit_manifest(|text| {
        swap(
            &text.replace(
                "features=\"tai-clock\" absence=\"section 5\"",
                "features=none",
            ),
            "feature name=tai-clock absent=\"section 5\"",
            "feature name=tai-clock ships=B4",
        )
    });
    fixture.pin_all();
    assert_eq!(fixture.refused().name, "feature-provision");
}

/// Check 6: what a run says of its features.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_feature_is_provisioned_on_its_floor_or_absent_with_a_reason() {
    let refused = |fixture: &Fixture, detail: &str| {
        let error = fixture.refused();
        assert_eq!(error.name, "feature-provision");
        assert!(error.detail.contains(detail), "{error:?}");
    };
    let mut fixture = Fixture::at("B4");
    fixture.provisioning = " ";
    refused(&fixture, "`cluster` is offered and not provisioned");

    let mut fixture = Fixture::at("B1");
    fixture.reason = " ";
    refused(&fixture, "is absent with no reason");

    // poll-report needs ABI 0.1.10.
    let mut fixture = Fixture::at("B1");
    fixture.offered.push("poll-report");
    assert!(matches!(fixture.run(), Run::Complete { .. }));
    let declared = b"abi_version=0.1.9\n".to_vec();
    fixture
        .release
        .sources
        .insert(VERSION_SOURCE.to_owned(), declared);
    fixture.linked.abi = [0, 1, 9];
    fixture.pin_all();
    refused(&fixture, "`poll-report` is offered below its ABI floor");
}

/// The bound of the manifest, the report and the ledger: 1 MiB, inclusive.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn evidence_over_its_bound_is_refused() {
    const BOUND: usize = 1024 * 1024;
    let padded = |text: &str, length: usize| {
        let mut text = text.to_owned();
        text.extend(std::iter::repeat_n('\n', length - text.len()));
        text
    };
    let mut fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    for (length, report, ledger) in [
        (BOUND, "report", "ledger"),
        (BOUND + 1, "gate-input", "gate-input"),
    ] {
        let long = Evidence {
            report: padded(&evidence.report, length),
            ..evidence.clone()
        };
        assert_eq!(fixture.gate(&long).unwrap_err().name, report);
        let long = Evidence {
            ledger: padded(&evidence.ledger, length),
            ..evidence.clone()
        };
        assert_eq!(fixture.gate(&long).unwrap_err().name, ledger);
    }
    let text = String::from_utf8(fixture.manifest_bytes().unwrap()).unwrap();
    fixture.manifest = Some(padded(&text, BOUND));
    fixture.pin_all();
    assert!(matches!(fixture.run(), Run::Complete { .. }));
    fixture.manifest = Some(padded(&text, BOUND + 1));
    fixture.pin_all();
    let error = fixture.refused();
    assert_eq!(error.name, "manifest-entry");
    assert!(error.detail.contains("over 1048576 bytes"), "{error:?}");
}

/// The report has one form, so two readers never disagree on a line.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_report_line_is_written_one_way() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    let passed = "op.double.close passed\n";
    let mut reports: Vec<String> = [
        "op.double.close passed # by hand\n",
        "op.double.close  passed\n",
        " op.double.close passed\n",
        "op.double.close passed \n",
        "op.double.close\tpassed\n",
        "op.double.close passed\r\n",
        "op.double.close passed\n\n",
    ]
    .iter()
    .map(|broken| swap(&evidence.report, passed, broken))
    .collect();
    reports.push(evidence.report.trim_end().to_owned());
    for report in reports {
        let altered = Evidence {
            report,
            ..evidence.clone()
        };
        assert_eq!(fixture.gate(&altered).unwrap_err().name, "report");
    }
}

#[test]
fn every_feature_is_offered_or_absent_once() {
    let all = |value: &str| -> BTreeMap<String, String> {
        FEATURES
            .iter()
            .map(|name| ((*name).to_owned(), value.to_owned()))
            .collect()
    };
    Features::new(BTreeMap::new(), all("why")).unwrap();
    let mut unknown = all("why");
    unknown.insert("telepathy".to_owned(), "why".to_owned());
    let mut missing = all("why");
    missing.remove("cluster");
    for (offered, absent) in [
        (all("how"), all("why")),
        (BTreeMap::new(), unknown),
        (BTreeMap::new(), missing),
    ] {
        assert!(Features::new(offered, absent).is_err());
    }
}

/// Control 13: over a suite that holds no handler scenario, no step from B1
/// on can be claimed, whatever its `call` scenarios of a poll are.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_due_callback_behaviour_without_a_control_is_uncovered() {
    for step in ["B1", "B4"] {
        let fixture = Fixture::without_handlers_at(step);
        let evidence = complete(fixture.run());
        assert_eq!(names(&evidence.errors), ["uncovered-obligation"]);
        let due: Vec<&str> = HANDLERS
            .iter()
            .filter(|(_, _, since)| *since <= step)
            .map(|(behaviour, ..)| *behaviour)
            .collect();
        assert_eq!(evidence.errors[0].detail, due.join(" "), "{step}");
        assert_eq!(
            fixture.gate(&evidence).unwrap_err().name,
            "uncovered-obligation"
        );
    }
}

/// Control 14: before B4 the Cluster behaviours of the mixed rows raise
/// nothing and cover nothing.
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn a_behaviour_before_its_step_is_not_due_and_not_covered() {
    let fixture = Fixture::at("B1");
    let evidence = complete(fixture.run());
    assert_eq!(names(&evidence.errors), Vec::<&str>::new());
    for id in [
        "cluster.close.twice",
        "cluster.statuses.typed",
        "cluster.handler.failure",
    ] {
        let entry = line(&evidence.ledger, &format!("behaviour {id} "));
        assert!(entry.contains(" state not-due"), "{entry}");
    }
    assert!(line(&evidence.ledger, "behaviour close.twice ").contains(" state due covered"));
    // An absent feature is told apart from a step still to come.
    assert!(
        line(&evidence.ledger, "behaviour conflated.close.twice ")
            .contains(" state feature-absent")
    );
    let count = |state: &str| {
        evidence
            .ledger
            .lines()
            .filter(|line| line.starts_with("behaviour ") && line.contains(state))
            .count()
    };
    let totals = line(&evidence.ledger, "totals ");
    assert!(
        totals.contains(&format!(" not-due {} ", count(" state not-due"))),
        "{totals}"
    );
    assert!(
        totals.contains(&format!(" covered {} ", count(" state due covered"))),
        "{totals}"
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn each_required_driver_needs_a_run_of_its_own() {
    let released = Fixture::at("B1");
    let mut nightly = released.clone();
    nightly.claim.driver = driver("nightly");
    let (first, second) = (complete(released.run()), complete(nightly.run()));
    let manifest = released.manifest_bytes();
    let one = released.gate_inputs(&first, manifest.as_deref());
    let two = nightly.gate_inputs(&second, manifest.as_deref());
    let required = ["released", "nightly"];
    assert_eq!(gate_drivers(&required, &[one, two]), Ok(Verdict::Covered));
    let failed = |runs: &[GateInputs<'_>]| gate_drivers(&required, runs).unwrap_err().name;
    assert_eq!(failed(&[one]), "driver-matrix");
    assert_eq!(failed(&[one, one]), "driver-matrix");
    // One driver's evidence presented for the other.
    let lent = GateInputs {
        report: one.report,
        ledger: one.ledger,
        ..two
    };
    assert_eq!(failed(&[one, lent]), "ledger");
    let mut other_build = nightly.clone();
    other_build.claim.revision = "fixture-build-2".to_owned();
    let mut unidentified = nightly.clone();
    unidentified.claim.driver.artifact = "nightly.tar".to_owned();
    for fixture in [other_build, unidentified] {
        let evidence = complete(fixture.run());
        let inputs = fixture.gate_inputs(&evidence, manifest.as_deref());
        assert_eq!(failed(&[one, inputs]), "driver-matrix");
    }
    assert_eq!(gate_drivers(&[], &[]).unwrap_err().name, "driver-matrix");

    // One driver under both kinds, each with a ledger the gate accepts.
    let mut same = released.clone();
    same.claim.driver.kind = "nightly".to_owned();
    let evidence = complete(same.run());
    assert_eq!(same.gate(&evidence), Ok(Verdict::Covered));
    let inputs = same.gate_inputs(&evidence, manifest.as_deref());
    assert_eq!(failed(&[one, inputs]), "driver-matrix");
    // Nor is it two drivers under two spellings of its revision or digest.
    let respelled: [fn(&mut Driver); 7] = [
        |driver| driver.revision = driver.revision.to_uppercase(),
        |driver| driver.revision.push(' '),
        // Nothing shows: a zero width space, a byte order mark, a DEL.
        |driver| driver.revision.push('\u{200b}'),
        |driver| driver.revision.insert(0, '\u{feff}'),
        |driver| driver.revision.push('\u{7f}'),
        |driver| driver.artifact = driver.artifact.to_uppercase(),
        |driver| {
            driver.revision = "nightly-revision".to_owned();
            driver.artifact = driver.artifact.to_uppercase();
        },
    ];
    for respell in respelled {
        let mut same = same.clone();
        respell(&mut same.claim.driver);
        assert_ne!(same.claim.driver, released.claim.driver);
        let evidence = complete(same.run());
        let inputs = same.gate_inputs(&evidence, manifest.as_deref());
        assert_eq!(failed(&[one, inputs]), "driver-matrix");
    }
    // Another revision that builds the same bytes is another driver.
    same.claim.driver.revision = "nightly-revision".to_owned();
    let evidence = complete(same.run());
    let inputs = same.gate_inputs(&evidence, manifest.as_deref());
    assert_eq!(
        gate_drivers(&required, &[one, inputs]),
        Ok(Verdict::Covered)
    );

    // Another validation source, which each run alone pins and passes.
    let mut other_source = nightly.clone();
    other_source
        .release
        .sources
        .get_mut(HEADER_SOURCE)
        .unwrap()
        .push(b'\n');
    other_source.pin_all();
    let evidence = complete(other_source.run());
    assert_eq!(other_source.gate(&evidence), Ok(Verdict::Covered));
    let inputs = other_source.gate_inputs(&evidence, manifest.as_deref());
    assert_eq!(failed(&[one, inputs]), "driver-matrix");
}

/// The Cluster counterparts over the Rust client's public API: a scenario
/// needs no hook to feed it, and each one can fail.
#[cfg(not(karyos_package))]
#[test]
#[cfg_attr(
    miri,
    ignore = "reads the suite's files, which Miri's isolation forbids"
)]
fn the_cluster_scenarios_hold_over_the_rust_client_and_catch_a_broken_one() {
    use super::cluster_facade::{Fault, run_scenario};
    use crate::Layer;
    let semantic: Vec<_> = crate::scenarios()
        .into_iter()
        .filter(|scenario| {
            // The Rust client has no poll, and so no handler of one.
            scenario.id.starts_with("op.cluster.")
                && !scenario.features.contains("cluster-poll-handler")
        })
        .collect();
    assert_eq!(semantic.len(), 8);
    for scenario in &semantic {
        assert_eq!(
            super::semantic_harness::derive_layer_from_steps(scenario),
            Ok(Layer::Semantic)
        );
        run_scenario(scenario, None);
    }
    let caught = |fault| -> Vec<&str> {
        semantic
            .iter()
            .filter(|scenario| {
                std::panic::catch_unwind(|| run_scenario(scenario, Some(fault))).is_err()
            })
            .map(|scenario| scenario.id.strip_prefix("op.cluster.").unwrap())
            .collect()
    };
    for (fault, by) in [
        (Fault::CloseAnswersClosed, "double.close"),
        (Fault::RefusalsLoseTheirName, "typed.statuses"),
        (Fault::OutcomesLoseTheirType, "retry.outcomes"),
        (Fault::UnknownIsResent, "unknown.not.resubmitted"),
        (Fault::GenerationIsHidden, "leader.generation"),
        (Fault::ResendKeepsItsRoute, "delayed.redirects"),
        (Fault::ResendKeepsItsRoute, "delayed.standby"),
        (Fault::ResendKeepsItsRoute, "delayed.no.leader"),
    ] {
        let caught = caught(fault);
        assert!(caught.contains(&by), "{fault:?}: {caught:?}");
    }
}

/// The faults of a poll with a handler, each with the behaviour whose
/// scenarios must catch it and the result a subscription's and the Cluster
/// client's catch it by.
const HANDLER_FAULTS: [(Fault, &str, [&str; 2]); 9] = [
    (Fault::InnerPollIsDeferred, "reentrant", ["reentered"; 2]),
    // The inner poll then answers `busy`: refused, under the wrong name.
    (Fault::HandlerOnAnotherThread, "reentrant", ["reentered"; 2]),
    (Fault::FailureIsSwallowed, "failure", ["failed"; 2]),
    (Fault::LaterFailureIsSwallowed, "failure", ["failed"; 2]),
    (Fault::FailureIsReplaced, "failure", ["failed"; 2]),
    (Fault::ItemsAfterItAreLost, "failure", ["delivered"; 2]),
    (
        Fault::ItemsAfterALaterOneAreLost,
        "failure",
        ["delivered"; 2],
    ),
    (
        Fault::FailedItemIsRepeated,
        "failure",
        ["messages", "kinds"],
    ),
    (Fault::HandlerOnAnotherThread, "thread", ["thread"; 2]),
];

/// Each handler scenario fails over a binding that breaks its behaviour,
/// for a subscription's handler and for the Cluster client's. The test
/// `the_suite_covers_every_cluster_and_every_handler_behaviour` passes them
/// all without a fault.
#[test]
#[cfg_attr(miri, ignore = "runs the semantic adapter, which Miri forbids")]
fn each_handler_scenario_catches_a_binding_that_breaks_it() {
    let fixture = Fixture::at("B4");
    let (statuses, live) = (statuses(), live_binary_target().unwrap());
    for (fault, behaviour, results) in HANDLER_FAULTS {
        let mut caught = BTreeMap::new();
        let _ = fixture.run_with(semantic_plan, |entry| {
            let id = &entry.scenario().id;
            if id.contains(".handler.") {
                let outcome = execute_with_fault(entry, &statuses, &live, Some(fault));
                if let SemanticOutcome::Failed(why) = outcome {
                    caught.insert(id.clone(), why);
                }
            }
            SemanticOutcome::Passed
        });
        for (object, result) in ["subscription", "cluster"].iter().zip(results) {
            let id = format!("op.{object}.handler.{behaviour}");
            let why = caught
                .get(&id)
                .unwrap_or_else(|| panic!("{fault:?} passes {id}"));
            assert!(why.contains(&format!(": `{result}`")), "{fault:?}: {why}");
        }
    }
}

/// The same over the Rust client's own poll, for what it lets a caller
/// write: a handler that polls its subscription does not compile
/// (`subscription_facade`).
#[cfg(not(karyos_package))]
#[test]
#[cfg_attr(miri, ignore = "runs a driver, which Miri forbids")]
fn the_subscription_handler_scenarios_hold_over_the_rust_client_and_catch_a_broken_one() {
    use super::subscription_facade::run_scenario;
    let scenarios = crate::scenarios();
    let of = |behaviour: &str| {
        let id = format!("op.subscription.handler.{behaviour}");
        scenarios.iter().find(|scenario| scenario.id == id).unwrap()
    };
    for behaviour in ["failure", "thread"] {
        run_scenario(of(behaviour), None);
    }
    for (fault, behaviour, [result, _]) in HANDLER_FAULTS {
        if behaviour != "reentrant" {
            let scenario = of(behaviour);
            let ran = std::panic::catch_unwind(|| run_scenario(scenario, Some(fault)));
            let why = *ran.unwrap_err().downcast::<String>().unwrap();
            assert!(why.contains(&format!(": `{result}`")), "{fault:?}: {why}");
        }
    }
}
