// SPDX-License-Identifier: Apache-2.0

//! The `karyos-agent` binary says, on standard error, what the open of
//! its operations journal found between the journal directory's catalog
//! and its integrity journal (Linux; karyos#1367): one warning with the
//! catalog records an earlier start left without a chain record, which
//! this start chained, and one error, at every start, with the recordings
//! the integrity journal contradicts. A start that finds neither logs
//! neither.

#![cfg(target_os = "linux")]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use karyos_archive::catalog::{CATALOG, Catalog, NewRecording, SourceIncarnation, StreamFormat};
use karyos_archive::disk::StdDisk;
use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

use common::Spawned;

const CHAINED: &str = "the operations journal chained";
const CONFLICT: &str = "the operations journal's catalog and its integrity journal disagree";

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "karyos-journal-catalog-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("driver")).unwrap();
    dir
}

/// A journal directory as an open leaves it when it dies between the
/// catalog record and its chain record, or as a version that did not
/// chain it leaves it: the journal's `Started` in the catalog, with
/// `required` as given, and, with `store`, the recording's store. No
/// integrity journal.
fn unchained_journal(journal: &Path, required: bool, store: bool) {
    let term = karyos_sys::sizing::MIN_TERM_LENGTH;
    let geometry = Geometry::new(term, u64::from(term)).unwrap();
    std::fs::create_dir_all(journal).unwrap();
    let mut catalog = Catalog::open(StdDisk, journal).unwrap().catalog;
    let recording = catalog
        .start(NewRecording {
            stream_id: 0,
            session_id: 0,
            channel: karyos_agent::journal::CHANNEL,
            start: 0,
            start_time_ns: 10,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [0, 0],
                    registration: 0,
                    incarnation: 0,
                },
            },
            required,
        })
        .unwrap();
    assert_eq!(recording, 1);
    if store {
        let created = SegmentStore::create(
            StdDisk,
            journal,
            recording,
            geometry,
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        drop(created);
    }
}

/// The agent binary on `dir`'s journal, its standard error in `log`.
fn spawn_agent(dir: &Path, log: &Path) -> Spawned {
    let _ = std::fs::remove_dir_all(dir.join("api"));
    let child = Spawned(
        Command::new(env!("CARGO_BIN_EXE_karyos-agent"))
            .arg("--api-dir")
            .arg(dir.join("api"))
            .arg("--driver")
            .arg(dir.join("driver"))
            .arg("--journal")
            .arg(dir.join("journal"))
            .arg("--role")
            .arg(format!("{}=viewer", karyos_sys::ipc::own_uid()))
            .arg("--refresh-ms")
            .arg("10")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(log).unwrap()))
            .spawn()
            .unwrap(),
    );
    // Serving once its socket exists: the journal is open by then.
    let start = Instant::now();
    while !dir.join("api").join("agent.sock").exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "never served");
        std::thread::sleep(Duration::from_millis(5));
    }
    child
}

/// Runs the agent on `dir` until it serves, stops it with `SIGTERM`, and
/// gives what it wrote to standard error.
fn run(dir: &Path, name: &str) -> String {
    let log = dir.join(format!("{name}.log"));
    let mut agent = spawn_agent(dir, &log);
    // Only while the agent is unreaped (karyos#1425).
    let exited = karyos_sys::test_signal::signal(&mut agent, "TERM").unwrap();
    assert_eq!(exited, None, "the agent exited before SIGTERM");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = agent.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = agent.kill();
            panic!("the agent did not exit");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let logged = std::fs::read_to_string(&log).unwrap();
    assert_eq!(status.code(), Some(0), "{name}:\n{logged}");
    logged
}

fn lines<'a>(logged: &'a str, what: &str) -> Vec<&'a str> {
    logged.lines().filter(|line| line.contains(what)).collect()
}

/// A journal directory whose `Started` no integrity journal chains: the
/// first start chains it and logs one warning with the count; the second
/// logs nothing. Neither logs a conflict.
#[test]
fn the_agent_logs_the_catalog_records_its_journal_chained_late() {
    let dir = dir("late");
    unchained_journal(&dir.join("journal"), true, true);

    let logged = run(&dir, "first");
    let warned = lines(&logged, CHAINED);
    assert_eq!(warned.len(), 1, "{logged}");
    assert!(
        warned[0].starts_with("karyos-agent: warning: "),
        "{}",
        warned[0]
    );
    assert!(
        warned[0].contains("chained 1 catalog records"),
        "{}",
        warned[0]
    );
    assert!(lines(&logged, CONFLICT).is_empty(), "{logged}");

    let logged = run(&dir, "second");
    assert!(lines(&logged, CHAINED).is_empty(), "{logged}");
    assert!(lines(&logged, CONFLICT).is_empty(), "{logged}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A journal the agent started itself has its `Started` chained as it is
/// written: no start logs a warning. Its `Started` is then replaced in
/// the catalog by one that differs in its `required` flag only: every
/// start logs one error that names recording 1 and its one record left
/// unchained, and no warning.
#[test]
fn the_agent_logs_a_catalog_its_integrity_journal_contradicts_at_every_start() {
    let dir = dir("conflict");
    for name in ["first", "second"] {
        let logged = run(&dir, name);
        assert!(lines(&logged, CHAINED).is_empty(), "{name}:\n{logged}");
        assert!(lines(&logged, CONFLICT).is_empty(), "{name}:\n{logged}");
    }

    let journal = dir.join("journal");
    let mine = std::fs::read(journal.join(CATALOG)).unwrap();
    std::fs::write(journal.join(CATALOG), flagged(&mine)).unwrap();

    for name in ["third", "fourth"] {
        let logged = run(&dir, name);
        let errors = lines(&logged, CONFLICT);
        assert_eq!(errors.len(), 1, "{name}:\n{logged}");
        assert!(
            errors[0].starts_with("karyos-agent: error: "),
            "{name}: {}",
            errors[0]
        );
        assert!(
            errors[0].contains("about 1 recordings, [1]:"),
            "{name}: {}",
            errors[0]
        );
        assert!(
            errors[0].contains("; 1 of their catalog records"),
            "{name}: {}",
            errors[0]
        );
        assert!(lines(&logged, CHAINED).is_empty(), "{name}:\n{logged}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The catalog `bytes`, whose one record is a `Started`, with that
/// record's `required` flag as a catalog writes it unset and its CRC made
/// right again: the
/// record a catalog writes for the same recording when it is not
/// required.
fn flagged(bytes: &[u8]) -> Vec<u8> {
    // The header is 16 bytes; a record is its kind and its payload's
    // length, 2 bytes each, the payload and a CRC-32C of 4 over all
    // before it (ADR-0093, decision 0).
    let length = usize::from(u16::from_le_bytes([bytes[18], bytes[19]]));
    let end = 16 + 4 + length;
    assert_eq!(bytes.len(), end + 4);
    let mut changed = bytes.to_vec();
    let (flag, required, optional) = required_at(bytes);
    assert_eq!(changed[flag], required);
    changed[flag] = optional;
    let crc = karyos_archive::crc32c::crc32c(&changed[16..end]);
    changed[end..].copy_from_slice(&crc.to_le_bytes());
    changed
}

/// Where the `required` flag of the one `Started` of the catalog `bytes`
/// is, and its value when set and when not: the one byte in which two
/// catalogs that differ in that flag only, written here, differ before
/// their CRC.
fn required_at(bytes: &[u8]) -> (usize, u8, u8) {
    let (yes, no) = (dir("flag-yes"), dir("flag-no"));
    unchained_journal(&yes.join("journal"), true, false);
    unchained_journal(&no.join("journal"), false, false);
    let required = std::fs::read(yes.join("journal").join(CATALOG)).unwrap();
    let optional = std::fs::read(no.join("journal").join(CATALOG)).unwrap();
    let _ = std::fs::remove_dir_all(&yes);
    let _ = std::fs::remove_dir_all(&no);
    assert_eq!(required.len(), bytes.len());
    assert_eq!(optional.len(), bytes.len());
    let differing: Vec<usize> = (0..required.len() - 4)
        .filter(|at| required[*at] != optional[*at])
        .collect();
    assert_eq!(differing.len(), 1);
    let at = differing[0];
    (at, required[at], optional[at])
}
