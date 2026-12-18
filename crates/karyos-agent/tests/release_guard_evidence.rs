// SPDX-License-Identifier: Apache-2.0

//! The signed-release operator path of karyos#1464, evidenced end to end
//! with the shipped binaries and nothing else: no `EmbeddedDriver`, no
//! build-tree binary, no in-process shortcut (D83). `karyosd` and
//! `karyos-agent` are the files the release artifact tarballs carried,
//! extracted and digest-verified by `scripts/evidence-release-guards.sh`,
//! which points this test at them through `KARYOS_RELEASE_KARYOSD` and
//! `KARYOS_RELEASE_AGENT` and counts its passes: run through that script,
//! never by hand, so an unevidenced run can never read as a pass.
//!
//! The lifecycle test is the acceptance evidence: two streams under two
//! guards of one shipped daemon, a client publishing on both through the
//! supported client surface, a close of one guard through the shipped
//! agent's socket that gates its publications alone, a reopen at the
//! closed epoch that a fresh publication handle binds as the fresh
//! incarnation with positions continuing past the seal, the journal's
//! close and reopen records read back through the agent, and the old
//! handle still gated after the reopen. The refusal test is the journal
//! asymmetry of owner item 51 at the process level: a reopen through an
//! agent without `--journal` is refused and never reaches the driver.

#![cfg(target_os = "linux")]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::Spawned;
use karyos_client::ipc::{RemoteClient, attach};
use karyos_client::{OfferOutcome, Outcome};
use karyos_protocol::cnc::StreamKey;
use karyos_sys::term_bytes::SharedTerms;

/// The stream and guard the lifecycle closes and reopens.
const ALPHA: StreamKey = StreamKey {
    stream_id: 2,
    session_id: 1,
};
/// The stream and guard that stay open throughout: the isolation control.
const BETA: StreamKey = StreamKey {
    stream_id: 3,
    session_id: 1,
};
/// The daemon opens each `--guard` once at start, so alpha is guard 1:
/// the streams are configured in command-line order and a stream's guard
/// is created when the stream is. `BETA` is never commanded, so its id
/// is never needed.
const ALPHA_GUARD: u64 = 1;

/// The shipped binary the script extracted, or a loud failure: an
/// unevidenced run never reads as a pass.
fn shipped(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var(name).unwrap_or_else(|_| {
        panic!("run through scripts/evidence-release-guards.sh: {name} is unset")
    }));
    assert!(path.is_file(), "{name} names no file: {}", path.display());
    path
}

/// A short test directory: the driver's socket path must fit a Unix
/// socket address (karyos#1421).
fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kre-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("driver").join(karyos_sys::ipc::SOCKET_NAME);
    assert!(
        socket.as_os_str().len() <= karyos_sys::ipc::SOCKET_PATH_MAX,
        "socket path {} too long: shorter TMPDIR",
        socket.display()
    );
    dir
}

/// The shipped `karyosd` on `dir` with the two guarded streams.
/// `KARYOS_EVIDENCE_NO_GUARDS` starts it without the `--guard` options,
/// the control inversion of the evidence: no publication can then read
/// a guard binding or a gate, so the lifecycle test must fail, proving
/// it does not pass vacuously.
fn daemon(dir: &Path, log: &Path) -> Spawned {
    let karyosd = shipped("KARYOS_RELEASE_KARYOSD");
    let mut command = Command::new(karyosd);
    command.arg("--dir").arg(dir.join("driver")).args([
        "--stream",
        &format!("{}:{}", ALPHA.stream_id, ALPHA.session_id),
        "--stream",
        &format!("{}:{}", BETA.stream_id, BETA.session_id),
    ]);
    if std::env::var("KARYOS_EVIDENCE_NO_GUARDS").is_err() {
        command.args([
            "--guard",
            &format!("alpha:{}:{}:4", ALPHA.stream_id, ALPHA.session_id),
            "--guard",
            &format!("beta:{}:{}:4", BETA.stream_id, BETA.session_id),
        ]);
    }
    command
        .args([
            "--term-length",
            "64k",
            "--startup-timeout",
            "120s",
            "--shutdown-linger",
            "5s",
            "--log-level",
            "warn",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(log).unwrap());
    Spawned(command.spawn().unwrap())
}

/// The shipped `karyos-agent` against `dir`'s driver, with `journal` as
/// its `--journal` (`None`: no journal flag at all) and this uid a
/// risk-officer.
fn spawn_agent(dir: &Path, journal: Option<&Path>, log: &Path) -> Spawned {
    let binary = shipped("KARYOS_RELEASE_AGENT");
    let mut command = Command::new(binary);
    command
        .arg("--api-dir")
        .arg(dir.join("api"))
        .arg("--driver")
        .arg(dir.join("driver"))
        .arg("--role")
        .arg(format!("{}=risk-officer", karyos_sys::ipc::own_uid()))
        .arg("--refresh-ms")
        .arg("10")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(log).unwrap());
    if let Some(journal) = journal {
        command.arg("--journal").arg(journal);
    }
    Spawned(command.spawn().unwrap())
}

/// Attaches once the daemon's socket answers, within a bounded wait.
fn connect(dir: &Path) -> RemoteClient {
    let start = Instant::now();
    loop {
        match attach(&dir.join("driver"), Duration::from_secs(5), 16) {
            Ok(client) => return client,
            Err(error) => {
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "attach: {error:?}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// The stream's exclusive publication, taken once its grant completes.
fn publication(
    client: &mut RemoteClient,
    key: StreamKey,
) -> karyos_client::ClientPublication<SharedTerms> {
    let _ = client.add_publication(key, true).unwrap();
    let start = Instant::now();
    let mut grant = None;
    while grant.is_none() {
        assert!(start.elapsed() < Duration::from_secs(15), "no grant");
        let _ = client.poll(usize::MAX, |completion| match completion.outcome {
            Outcome::Fetchable(fetchable) => grant = Some(fetchable),
            other => panic!("expected a grant, got {other:?}"),
        });
        std::thread::yield_now();
    }
    client.take_publication(&grant.unwrap()).unwrap()
}

/// Offers `payload`, within the client's service of its connection.
fn offer(
    client: &mut RemoteClient,
    publication: &mut karyos_client::ClientPublication<SharedTerms>,
    payload: &[u8],
) -> OfferOutcome {
    let outcome = publication.offer(payload).unwrap();
    let _ = client.poll(usize::MAX, |_| {});
    outcome
}

/// Sends `request` to the agent socket of `dir` and reads its answer,
/// bounded so a stuck serve fails the test instead of hanging it.
fn ask(dir: &Path, request: &str) -> String {
    let socket = dir.join("api").join(karyos_agent::server::SOCKET_NAME);
    let start = Instant::now();
    let mut stream = loop {
        if let Ok(stream) = UnixStream::connect(&socket) {
            break stream;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "no agent socket");
        std::thread::sleep(Duration::from_millis(5));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .write_all(format!("KARYOS-AGENT 1 {request}\n").as_bytes())
        .unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer).unwrap();
    answer
}

/// The epoch of the `"state":{"epoch":N,...}` in a guard answer.
fn epoch_of(answer: &str) -> u64 {
    let marker = "\"state\":{\"epoch\":";
    let at = answer
        .find(marker)
        .unwrap_or_else(|| panic!("no state in {answer}"));
    let rest = &answer[at + marker.len()..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

/// The close, reopen and isolation evidence of the operator path.
#[test]
#[ignore = "release evidence: scripts/evidence-release-guards.sh"]
fn shipped_binaries_close_and_reopen_one_guard_of_two() {
    let dir = dir("cycle");
    let daemon = daemon(&dir, &dir.join("karyosd.log"));
    let journal = dir.join("journal");
    let mut agent = spawn_agent(&dir, Some(&journal), &dir.join("agent.log"));
    let mut client = connect(&dir);

    // Both guards open at epoch 2: the daemon opened each once at start.
    let mut alpha = publication(&mut client, ALPHA);
    let mut beta = publication(&mut client, BETA);
    assert_eq!(alpha.guard().unwrap().epoch(), 2, "alpha binding");
    assert_eq!(beta.guard().unwrap().epoch(), 2, "beta binding");
    let mut positions = Vec::new();
    for payload in [b"one", b"two"] {
        match offer(&mut client, &mut alpha, payload) {
            OfferOutcome::Accepted { position, .. } => positions.push(position),
            other => panic!("alpha not accepted before close: {other:?}"),
        }
    }
    match offer(&mut client, &mut beta, b"beta-before") {
        OfferOutcome::Accepted { .. } => {}
        other => panic!("beta not accepted before close: {other:?}"),
    }

    // Close alpha through the shipped agent, as the operator would.
    let closed = ask(
        &dir,
        &format!(
            "guard-close {} {ALPHA_GUARD} evidence close",
            dir.join("driver").display()
        ),
    );
    assert!(
        closed.contains(&format!("\"guard\":{ALPHA_GUARD}")) && closed.contains("\"open\":false"),
        "close answer: {closed}"
    );
    let closed_epoch = epoch_of(&closed);

    // Alpha's publication is gated; beta's keeps publishing: the close
    // reached exactly the guard it named, no other.
    assert!(
        matches!(offer(&mut client, &mut alpha, b"late"), OfferOutcome::Gated),
        "alpha not gated after close"
    );
    match offer(&mut client, &mut beta, b"beta-during") {
        OfferOutcome::Accepted { .. } => {}
        other => panic!("beta not accepted during alpha's close: {other:?}"),
    }

    // Reopen at the epoch the close answer reported: the epoch is the
    // compare-and-set expectation, not the epoch to open at.
    let reopened = ask(
        &dir,
        &format!(
            "guard-reopen {} {ALPHA_GUARD} {closed_epoch} evidence reopen",
            dir.join("driver").display()
        ),
    );
    assert!(
        reopened.contains("\"open\":true"),
        "reopen answer: {reopened}"
    );
    let open_epoch = epoch_of(&reopened);
    assert!(open_epoch > closed_epoch, "reopen epoch did not advance");

    // The sealed incarnation accepts nothing again; a fresh handle binds
    // the fresh incarnation and its positions continue past the seal.
    assert!(
        matches!(
            offer(&mut client, &mut alpha, b"still late"),
            OfferOutcome::Gated
        ),
        "the old incarnation took an offer after the reopen"
    );
    // The stream is exclusive: the sealed handle's slot must be free
    // before the fresh publication is added.
    drop(alpha);
    let mut fresh = publication(&mut client, ALPHA);
    assert_eq!(
        fresh.guard().unwrap().epoch(),
        open_epoch,
        "the fresh handle is not the fresh incarnation"
    );
    let highest = positions.iter().max().copied().unwrap_or(0);
    match offer(&mut client, &mut fresh, b"reborn") {
        OfferOutcome::Accepted { position, .. } => {
            assert!(
                position > highest,
                "position {position} did not continue past {highest}"
            );
        }
        other => panic!("the fresh incarnation did not accept: {other:?}"),
    }

    // The journal evidences the close and the reopen, each request
    // answered, through the agent socket any role may read. The history
    // serves the journal's durable end: an outcome record, appended after
    // its answer, is in it once a durable append covers it. The operator
    // stop is that append (`agent stopped`, durable, owner item 55), so
    // the audit an operator runs after stopping and restarting the agent
    // holds every record of the run; the restart, finding the clean
    // stop, records no unknown interval.
    let exited = karyos_sys::test_signal::signal(&mut agent, "TERM").unwrap();
    assert_eq!(exited, None, "the agent exited before SIGTERM");
    let start = Instant::now();
    loop {
        if let Some(status) = agent.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0), "the operator stop was not clean");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "the agent did not stop"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let restarted = spawn_agent(&dir, Some(&journal), &dir.join("agent-restart.log"));
    let kinds = [
        "close_request",
        "close_outcome",
        "reopen_request",
        "reopen_outcome",
        "agent_stopped",
    ];
    let start = Instant::now();
    let history = loop {
        let history = ask(&dir, "journal-history");
        if kinds
            .iter()
            .all(|kind| history.contains(&format!("\"kind\":\"{kind}\"")))
        {
            break history;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "journal history incomplete: {history}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        history.contains("\"unknown_intervals\":[]"),
        "an operation ended inside an unknown interval: {history}"
    );

    drop(restarted);
    drop(daemon);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reopen through an agent without `--journal` is refused before
/// anything is sent: the guard stays closed at the epoch the close
/// reported, which a second close shows unchanged.
#[test]
#[ignore = "release evidence: scripts/evidence-release-guards.sh"]
fn a_reopen_without_the_journal_is_refused_and_never_sent() {
    let dir = dir("bare");
    let daemon = daemon(&dir, &dir.join("karyosd.log"));
    // No `--journal`: the agent still serves, but a reopen fails closed.
    let agent = spawn_agent(&dir, None, &dir.join("agent.log"));
    let mut client = connect(&dir);
    let mut alpha = publication(&mut client, ALPHA);

    let closed = ask(
        &dir,
        &format!(
            "guard-close {} {ALPHA_GUARD} evidence close",
            dir.join("driver").display()
        ),
    );
    assert!(closed.contains("\"open\":false"), "close answer: {closed}");
    let closed_epoch = epoch_of(&closed);
    assert!(
        matches!(offer(&mut client, &mut alpha, b"late"), OfferOutcome::Gated),
        "alpha not gated after close"
    );

    let refused = ask(
        &dir,
        &format!(
            "guard-reopen {} {ALPHA_GUARD} {closed_epoch} evidence reopen",
            dir.join("driver").display()
        ),
    );
    assert_eq!(
        refused.trim_end(),
        r#"{"error":"journal unavailable"}"#,
        "reopen answer: {refused}"
    );

    // Nothing was sent: the guard is still closed at the same epoch,
    // which an idempotent second close shows.
    let again = ask(
        &dir,
        &format!(
            "guard-close {} {ALPHA_GUARD} evidence close again",
            dir.join("driver").display()
        ),
    );
    assert!(
        again.contains("\"open\":false") && epoch_of(&again) == closed_epoch,
        "the guard moved without a journal: {again}"
    );

    drop(agent);
    drop(daemon);
    let _ = std::fs::remove_dir_all(&dir);
}
