// SPDX-License-Identifier: Apache-2.0

//! The `karyos-agent` binary and an operations journal whose start did
//! not complete, or that cannot be opened (Linux; karyos#1373). A start
//! that died after the journal recording's `Started` and before its first
//! segment left a recording with no store: the next start completes its
//! creation and opens it. A journal that cannot be opened is never
//! silent: every start that leaves it unavailable says so on standard
//! error, and the view shows why.

#![cfg(target_os = "linux")]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};
use karyos_archive::disk::StdDisk;
use karyos_archive::segment::{Geometry, SyncPolicy};

const NOT_OPENED: &str = "could not be opened";
const CHAINED: &str = "the operations journal chained";

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "karyos-journal-start-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("driver")).unwrap();
    dir
}

/// The agent binary on `dir`'s journal, its standard error in `log`,
/// once it serves: its journal is open, or was found unavailable, by
/// then.
fn spawn_agent(dir: &Path, log: &Path) -> Child {
    let _ = std::fs::remove_dir_all(dir.join("api"));
    let child = Command::new(env!("CARGO_BIN_EXE_karyos-agent"))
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
        .unwrap();
    let start = Instant::now();
    while !dir.join("api").join("agent.sock").exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "never served");
        std::thread::sleep(Duration::from_millis(5));
    }
    child
}

/// The agent's view, as its API answers it.
fn view(dir: &Path) -> String {
    let socket = dir.join("api").join("agent.sock");
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(30), "never answered");
        let answer = UnixStream::connect(&socket).ok().and_then(|mut stream| {
            stream.write_all(b"KARYOS-AGENT 1 view\n").ok()?;
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).ok()?;
            Some(answer)
        });
        if let Some(answer) = answer.filter(|answer| answer.contains(r#""journal""#)) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Runs the agent on `dir` until it serves, takes its view, stops it with
/// `SIGTERM`, and gives the view and what it wrote to standard error.
fn run(dir: &Path, name: &str) -> (String, String) {
    let log = dir.join(format!("{name}.log"));
    let mut agent = spawn_agent(dir, &log);
    let view = view(dir);
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(agent.id().to_string())
        .status()
        .unwrap();
    assert!(sent.success());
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
    (view, logged)
}

/// How the view starts the unknown interval of a journal that could not
/// be opened: held in memory, at the position that names it.
fn unopened() -> String {
    format!(r#""gap":{{"position":{}"#, u64::MAX)
}

fn lines<'a>(logged: &'a str, what: &str) -> Vec<&'a str> {
    logged.lines().filter(|line| line.contains(what)).collect()
}

/// The segment files of recording 1 in the journal directory.
fn segments(journal: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(journal)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("0000000000000001-")
                && (name.ends_with(".seg") || name.ends_with(".idx"))
        })
        .collect();
    files.sort();
    files
}

/// A journal directory as a start leaves it when it dies after the
/// journal recording's `Started` is in the catalog and before its first
/// segment exists: the next start opens that recording, creates its
/// segment, leaves no outage marker and says nothing about a journal it
/// could not open; it chains the `Started` the dead start left, with the
/// one warning of karyos#1367. The start after it resumes the journal.
///
/// The directory has the outage marker beside it, as the starts of a
/// version before the fix left it when they could not open this journal:
/// the start that opens it records that outage as an unknown interval
/// with reason `journal_unavailable_at_start`, at a position in the
/// journal, and removes the marker.
#[test]
fn the_agent_opens_a_journal_whose_start_died_before_its_first_segment() {
    let dir = dir("unfinished");
    let journal = dir.join("journal");
    let term = karyos_sys::sizing::MIN_TERM_LENGTH;
    let geometry = Geometry::with_default_length(term).unwrap();
    std::fs::create_dir_all(&journal).unwrap();
    let mut catalog = Catalog::open(StdDisk, &journal).unwrap().catalog;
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
            required: true,
        })
        .unwrap();
    assert_eq!(recording, 1);
    drop(catalog);
    assert!(segments(&journal).is_empty());

    let marker = karyos_agent::journal::outage_marker(&journal);
    std::fs::write(&marker, "5").unwrap();
    for (name, chained) in [("first", 1), ("second", 0)] {
        let (view, logged) = run(&dir, name);
        if name == "first" {
            assert!(
                view.contains(r#""reason":"journal_unavailable_at_start""#),
                "{view}"
            );
            // Recorded: at a position of the journal, not the one of an
            // interval held in memory.
            assert!(!view.contains(&unopened()), "{view}");
        }
        assert!(lines(&logged, NOT_OPENED).is_empty(), "{name}:\n{logged}");
        assert_eq!(lines(&logged, CHAINED).len(), chained, "{name}:\n{logged}");
        assert!(view.contains(r#""recording":1"#), "{name}: {view}");
        assert!(view.contains(r#""unavailable":false"#), "{name}: {view}");
        assert!(!marker.exists(), "{name}");
        assert_eq!(segments(&journal).len(), 2, "{name}");
    }
    // One journal recording, as the dead start meant.
    let catalog = Catalog::open(StdDisk, &journal).unwrap().catalog;
    assert_eq!(catalog.recordings().len(), 1);
    drop(catalog);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A journal that cannot be opened is not silent. The agent's own
/// journal, sealed, then loses its segment files: its recording held
/// records, so nothing is created in their place, and every start that
/// leaves the journal unavailable writes one error line with the reason
/// and shows it in the view, with the outage marker beside the directory.
#[test]
fn the_agent_says_that_its_journal_could_not_be_opened() {
    let dir = dir("lost");
    let journal = dir.join("journal");
    let (view, logged) = run(&dir, "first");
    assert!(lines(&logged, NOT_OPENED).is_empty(), "{logged}");
    assert!(view.contains(r#""unavailable":false"#), "{view}");
    let files = segments(&journal);
    assert_eq!(files.len(), 2);
    for file in &files {
        std::fs::remove_file(file).unwrap();
    }

    let marker = karyos_agent::journal::outage_marker(&journal);
    for name in ["second", "third"] {
        let (view, logged) = run(&dir, name);
        let errors = lines(&logged, NOT_OPENED);
        assert_eq!(errors.len(), 1, "{name}:\n{logged}");
        assert!(
            errors[0].starts_with("karyos-agent: error: the operations journal in "),
            "{name}: {}",
            errors[0]
        );
        assert!(
            errors[0].contains("journal recording 1 has no segment left"),
            "{name}: {}",
            errors[0]
        );
        assert!(view.contains(r#""unavailable":true"#), "{name}: {view}");
        assert!(
            view.contains("journal recording 1 has no segment left"),
            "{name}: {view}"
        );
        // The interval of a journal that could not be opened, held in
        // memory at the position that names it, with its alert.
        assert!(
            view.contains(r#""reason":"journal_unavailable_at_start""#),
            "{name}: {view}"
        );
        assert!(view.contains(&unopened()), "{name}: {view}");
        assert!(view.contains(r#""kind":"journal_gap""#), "{name}: {view}");
        assert!(marker.exists(), "{name}");
        assert!(segments(&journal).is_empty(), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
