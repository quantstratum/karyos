// SPDX-License-Identifier: Apache-2.0

//! The tests that stand for a crate outside this workspace name only the
//! crates such a crate depends on (karyos#1350). Each says so in its
//! header; this test reads them and holds them to it, since a path of
//! another Karyos crate would let one pass on a surface no product can
//! reach.
//!
//! A file's code is what its lines hold before a `//`: the headers name
//! the crates they do without.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::Path;

/// The facade's module that is not supported surface (owner decision D83
/// of 2026-12-05). The word alone is refused, so that no import spelling
/// gets it past the check.
const EMBEDDED: &str = "embedded";

/// What one file may name.
struct Rule {
    /// The file, from this crate's directory.
    file: &'static str,
    /// The Karyos crates it may name, as paths spell them.
    crates: &'static [&'static str],
    /// Whether it may name [`EMBEDDED`]: only the test of that module's
    /// own types does.
    embedded: bool,
}

const RULES: [Rule; 3] = [
    Rule {
        file: "tests/facade_surface.rs",
        crates: &["karyos"],
        embedded: true,
    },
    Rule {
        file: "tests/conflated_surface.rs",
        crates: &["karyos", "karyos_archive"],
        embedded: false,
    },
    Rule {
        file: "../karyos-tools/tests/karyosd_product_harness.rs",
        crates: &["karyos", "karyos_archive"],
        embedded: false,
    },
];

/// The code of `source`: each line up to its comment.
fn code(source: &str) -> String {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The identifiers and keywords of `code`.
fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
}

/// What the code of `source` names against `rule`: every other Karyos
/// crate, and the embedded module where the rule does not allow it.
fn outside(source: &str, rule: &Rule) -> Vec<String> {
    let code = code(source);
    let mut found: Vec<String> = words(&code)
        .filter(|word| {
            let a_crate = *word == "karyos" || word.starts_with("karyos_");
            (a_crate && !rule.crates.contains(word)) || (*word == EMBEDDED && !rule.embedded)
        })
        .map(str::to_owned)
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Every listed file names only what its rule allows, and does name each
/// crate of its rule: a rule that allowed a crate its file no longer uses
/// would be wider than the file's header.
#[test]
fn the_external_crate_tests_name_only_the_supported_crates() {
    for rule in &RULES {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rule.file);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            outside(&source, rule),
            Vec::<String>::new(),
            "{} names paths outside the supported crates",
            rule.file
        );
        let code = code(&source);
        for name in rule.crates {
            assert!(
                code.contains(&format!("use {name}::")),
                "{} imports nothing of {name}",
                rule.file
            );
        }
        assert_eq!(
            words(&code).any(|word| word == EMBEDDED),
            rule.embedded,
            "{}: the embedded module",
            rule.file
        );
    }
}

/// The check itself: it finds another crate's path and the embedded
/// module in code, and reads past them in a comment.
#[test]
fn the_check_finds_a_path_outside_the_supported_crates() {
    let rule = &RULES[1];
    let found = |source: &str| outside(source, rule);
    assert_eq!(
        found("use karyos::Client;\nuse karyos_archive::disk::StdDisk;"),
        [""; 0]
    );
    assert_eq!(found("use karyos_sys::frame::Lane;"), ["karyos_sys"]);
    assert_eq!(
        found("let lane = karyos_client::Lane::ZERO; // not karyos_sys"),
        ["karyos_client"]
    );
    assert_eq!(found("//! This file names no `karyos_sys` path."), [""; 0]);
    assert_eq!(
        found("fn f(_: karyos::embedded::RemoteClient) {}"),
        [EMBEDDED]
    );
    assert_eq!(found("use karyos::{Client, embedded};"), [EMBEDDED]);
    // The daemon's name and a channel are not crates.
    assert_eq!(
        found("env!(\"CARGO_BIN_EXE_karyosd\"); let uri = \"karyos:ipc\";"),
        [""; 0]
    );
    // Where the rule allows the module, it is not found.
    assert_eq!(
        outside("use karyos::embedded::CommitOutcome;", &RULES[0]),
        [""; 0]
    );
    assert_eq!(
        outside("use karyos_archive::disk::StdDisk;", &RULES[0]),
        ["karyos_archive"]
    );
}
