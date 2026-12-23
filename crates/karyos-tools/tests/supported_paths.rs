// SPDX-License-Identifier: Apache-2.0

//! The tests that stand for a crate outside this workspace name only the
//! crates such a crate depends on (karyos#1350). Each says so in its
//! header; this test reads them and holds them to it, since a path of
//! another Karyos crate would let one pass on a surface no product can
//! reach.
//!
//! Every word of a file counts, in its comments and its strings too: the
//! check reads no Rust, so nothing a file writes hides a path from it. A
//! header that names a crate its file does without writes the package's
//! name, with a dash.
//!
//! The check is in this package because this package is not published:
//! it reads files of two crates, which only the workspace holds together,
//! and a test of the published `karyos` package would fail from that
//! package's own sources.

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
    /// The file, from this package's directory.
    file: &'static str,
    /// The Karyos crates it may name, as paths spell them.
    crates: &'static [&'static str],
    /// Whether it may name [`EMBEDDED`]: only the test of that module's
    /// own types does.
    embedded: bool,
}

const RULES: [Rule; 8] = [
    Rule {
        file: "../karyos/tests/facade_surface.rs",
        crates: &["karyos"],
        embedded: true,
    },
    Rule {
        file: "../karyos/tests/conflated_surface.rs",
        crates: &["karyos", "karyos_archive"],
        embedded: false,
    },
    // An external Port's delivery outcomes (karyos#1553).
    Rule {
        file: "../karyos/tests/delivery_surface.rs",
        crates: &["karyos", "karyos_archive"],
        embedded: false,
    },
    Rule {
        file: "tests/karyosd_product_harness.rs",
        crates: &["karyos", "karyos_archive"],
        embedded: false,
    },
    Rule {
        file: "tests/karyosd_trace_propagation.rs",
        crates: &["karyos"],
        embedded: false,
    },
    // The concurrent publisher on the facade alone (karyos#1480).
    Rule {
        file: "../karyos/tests/concurrent_publisher_surface.rs",
        crates: &["karyos"],
        embedded: false,
    },
    // The bindings on the facade alone (karyos#1427).
    Rule {
        file: "tests/karyosd_facade_archive.rs",
        crates: &["karyos"],
        embedded: false,
    },
    Rule {
        file: "../karyos/tests/cluster_client.rs",
        crates: &["karyos"],
        embedded: false,
    },
];

/// The words of `source`: its runs of letters, digits and underscores.
fn words(source: &str) -> impl Iterator<Item = &str> {
    source.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
}

/// What `source` names against `rule`: every other Karyos crate, and the
/// embedded module where the rule does not allow it.
fn outside(source: &str, rule: &Rule) -> Vec<String> {
    let mut found: Vec<String> = words(source)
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
        for name in rule.crates {
            assert!(
                source.contains(&format!("use {name}::")),
                "{} imports nothing of {name}",
                rule.file
            );
        }
        assert_eq!(
            words(&source).any(|word| word == EMBEDDED),
            rule.embedded,
            "{}: the embedded module",
            rule.file
        );
    }
}

/// The check itself: it finds another crate's path and the embedded
/// module wherever a file writes them, a comment and the rest of a line
/// after a string included.
#[test]
fn the_check_finds_a_path_outside_the_supported_crates() {
    let rule = &RULES[1];
    let found = |source: &str| outside(source, rule);
    assert_eq!(
        found("use karyos::Client;\nuse karyos_archive::disk::StdDisk;"),
        [""; 0]
    );
    assert_eq!(found("use karyos_sys::frame::Lane;"), ["karyos_sys"]);
    // Neither a comment nor a string hides what follows it on a line.
    assert_eq!(
        found("let slashes = \"//\"; let lane = karyos_client::Lane::ZERO;"),
        ["karyos_client"]
    );
    assert_eq!(
        found("let lane = Lane::ZERO; /* */ // */ use karyos_protocol::cnc;"),
        ["karyos_protocol"]
    );
    // A comment counts: a header writes the package's name, with a dash.
    assert_eq!(
        found("//! This file names no `karyos_sys` path."),
        ["karyos_sys"]
    );
    assert_eq!(
        found("//! This file names no path of `karyos-sys`."),
        [""; 0]
    );
    // The remote client's name is at the top level (karyos#1385); the
    // embedded path is refused whatever it names.
    assert_eq!(found("fn f(_: Client<karyos::RemoteClient>) {}"), [""; 0]);
    assert_eq!(
        found("fn f(_: karyos::embedded::RemoteClient) {}"),
        [EMBEDDED]
    );
    assert_eq!(found("use karyos::{Client, embedded};"), [EMBEDDED]);
    // The daemon's name, a channel and a driver's type are not crates.
    assert_eq!(
        found("env!(\"CARGO_BIN_EXE_karyosd\"); let uri = \"karyos:ipc\"; // EmbeddedDriver"),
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
