// SPDX-License-Identifier: Apache-2.0

//! `karyosd --archive` end to end (Linux; quantstratum-docs:
//! karyos/design/archive-host.md, H3): the daemon starts the recording a
//! `--record` names at boot through its control path, a client process
//! (this test) publishes on the recorded stream, a live listing over the
//! control streams shows the recording, a replay of it read by a remote
//! subscriber that joins after the Replay answer (H2b's replay gate) gives
//! every message back in order, and after a restart on the same archive
//! directory the catalog still lists it, stopped. The audit trail names the
//! grants on the control streams and the requests.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::io::{ErrorKind, Read};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use karyos_archive::client::list::{ListPoll, ListerConfig, Listing, RecordingLister};
use karyos_archive::client::{ControlRequests, ControlResponses};
use karyos_archive::control::{ControlMessage, RecordingState, ReplayRate, ResponseCode};
use karyos_archive::server::{MAX_ANSWER, MAX_REQUEST, replay_session_id};
use karyos_client::Outcome;
use karyos_client::{
    Client, ClientConcurrentPublication, ConcurrentOfferOutcome, Context, MessageLimit, OfferError,
    StreamId, Subscription,
};
use karyos_protocol::cnc::{StreamKey, SubscriberRole};
use karyos_sys::error::SysError;
use karyos_sys::term_bytes::SharedTerms;

/// The recorded stream: `--stream 2:1`.
const STREAM: i32 = 2;
const SESSION: i32 = 1;
/// The Archive's control streams.
const REQUESTS: i32 = 100;
const RESPONSES: i32 = 101;
/// Messages the client publishes.
const MESSAGES: u32 = 20;
/// The stream a replay is written to.
const TARGET: i32 = 300;
/// The startup deadline of every `karyosd` these tests start, past the
/// longest wait a test makes for a start ([`until`], 60 s): a start that a
/// loaded host's disk slows is ended by the test's own wait, which names
/// what it waited for, and not by a `karyosd` that exits at its default
/// 30 s (karyos#1355). The two tests of the deadline set their own.
const STARTUP_TIMEOUT: &str = "120s";

/// The directory of the test `name`, which is the driver's `--dir`.
///
/// Its name is short, `kda-<pid>-<eight hex digits of name>`, not the
/// test's own name: the driver's socket path under it must fit in a Unix
/// socket address ([`karyos_sys::ipc::SOCKET_PATH_MAX`] bytes), and
/// with the test's name it did not under a TMPDIR of 43 bytes
/// (karyos#1421). The socket path is now TMPDIR and at most 33 bytes
/// (a pid has at most seven digits on Linux), so a TMPDIR of up to 74
/// bytes fits there; under a longer one that does not fit the test fails
/// here and says so, by its name. The digits are a hash of `name`, the
/// same in every run.
fn dir(name: &str) -> PathBuf {
    // FNV-1a, 32 bits.
    let hash = name.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    let dir = std::env::temp_dir().join(format!("kda-{}-{hash:08x}", std::process::id()));
    let socket = dir.join(karyos_sys::ipc::SOCKET_NAME);
    let length = socket.as_os_str().len();
    assert!(
        length <= karyos_sys::ipc::SOCKET_PATH_MAX,
        "test {name}: the driver's socket path {} is {length} bytes long and a Unix socket \
         address holds {}: run it with a shorter TMPDIR",
        socket.display(),
        karyos_sys::ipc::SOCKET_PATH_MAX
    );
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Whether this host has no time identity (macOS), in which case the
/// calling test cannot run and returns. It says so with the line the
/// Linux gate counts (karyos#1401), written straight to standard error:
/// libtest keeps an `eprintln!` to itself for a test that passes, so a
/// silent return read as `ok` in every log. The thread's name is the
/// test's.
fn no_time_identity() -> bool {
    use std::io::Write as _;

    if karyos_sys::host_clock::time_identity().is_ok() {
        return false;
    }
    let thread = std::thread::current();
    let line = format!(
        "KARYOS-SKIP host: {}: no time identity on this host\n",
        thread.name().unwrap_or("?")
    );
    let _ = std::io::stderr().write_all(line.as_bytes());
    true
}

/// A `karyosd` process, killed when the test ends however it ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Daemon {
    /// Starts `karyosd` on `dir`, recording in `archive`, with `extra`
    /// arguments; its log goes to `log`.
    ///
    /// Its startup deadline is [`STARTUP_TIMEOUT`] unless `extra` sets
    /// another: an option given twice takes its last value.
    fn start(dir: &Path, archive: &Path, extra: &[&str], log: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_karyosd"))
            .arg("--dir")
            .arg(dir)
            .arg("--archive")
            .arg(archive)
            .args(["--startup-timeout", STARTUP_TIMEOUT])
            .args([
                "--archive-control",
                &format!("{REQUESTS},{RESPONSES}"),
                "--archive-anchor-interval",
                "3600s",
                "--archive-min-free",
                "0",
                "--stream",
                &format!("{STREAM}:{SESSION}"),
                "--term-length",
                "64k",
                "--shutdown-linger",
                "5s",
                "--log-level",
                "info",
            ])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(log).unwrap())
            .spawn()
            .unwrap();
        Self(child)
    }

    /// Sends `SIGTERM` and waits for the exit. A daemon that has already
    /// exited is not signalled (karyos#1425): its exit is the answer.
    fn stop(&mut self) -> ExitStatus {
        if let Some(status) = karyos_sys::test_signal::signal(&mut self.0, "TERM").unwrap() {
            return status;
        }
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(
                start.elapsed() < Duration::from_secs(40),
                "karyosd did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Sends `SIGSTOP` and waits until every thread has stopped: one inside
    /// a system call ends the call first. From then on the daemon changes no
    /// file until [`Daemon::resume`], and a kill leaves the files as they
    /// are.
    fn freeze(&mut self) {
        self.signal_running("STOP");
        let tasks = format!("/proc/{}/task", self.0.id());
        // The state is the field after the name, which is in parentheses.
        let stopped = || {
            std::fs::read_dir(&tasks).unwrap().flatten().all(|task| {
                std::fs::read_to_string(task.path().join("stat")).is_ok_and(|stat| {
                    stat.rsplit_once(") ")
                        .is_some_and(|(_, fields)| fields.starts_with('T'))
                })
            })
        };
        let start = Instant::now();
        while !stopped() {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "karyosd did not freeze"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Lets a frozen daemon run again.
    fn resume(&mut self) {
        self.signal_running("CONT");
    }

    fn signal_running(&mut self, name: &str) {
        let exited = karyos_sys::test_signal::signal(&mut self.0, name).unwrap();
        assert_eq!(exited, None, "karyosd exited before SIG{name}");
    }
}

/// A client of the daemon in `dir`, once its socket answers.
fn connect(dir: &Path) -> Client<karyos_client::ipc::RemoteClient> {
    let start = Instant::now();
    loop {
        let context = Context::builder()
            .dir(dir)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        match Client::connect(context) {
            Ok(client) => return client,
            Err(error) => {
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "connect: {error}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// The request stream, through the client's concurrent handle.
struct Requests(ClientConcurrentPublication<SharedTerms>);

impl ControlRequests for Requests {
    fn send(&mut self, message: &[u8]) -> bool {
        matches!(
            self.0.offer(message),
            Ok(ConcurrentOfferOutcome::Accepted { .. })
        )
    }
}

/// The response stream, through the client's subscription.
struct Responses(Subscription<SharedTerms>);

impl ControlResponses for Responses {
    fn next(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut length = None;
        let _ = self.0.poll(
            |bytes, _| {
                if let Some(to) = out.get_mut(..bytes.len()) {
                    to.copy_from_slice(bytes);
                    length = Some(bytes.len());
                }
            },
            MessageLimit::new(1),
        );
        length
    }
}

/// Lists the recordings over the control streams, as the management agent
/// and `karyos-catalog list --live` do.
fn list(client: &mut Client<karyos_client::ipc::RemoteClient>) -> Listing {
    let requests = client
        .add_concurrent_publication("karyos:ipc", StreamId::new(REQUESTS))
        .unwrap();
    let responses = client
        .add_subscription("karyos:ipc", StreamId::new(RESPONSES))
        .unwrap();
    let mut lister = RecordingLister::new(
        ListerConfig::new(0xC1),
        Requests(requests),
        Responses(responses),
    );
    lister.start();
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(10), "no listing");
        let _ = client.poll();
        match lister.poll() {
            ListPoll::Done(listing) => return listing,
            ListPoll::Pending => std::thread::sleep(Duration::from_millis(1)),
            other => panic!("listing: {other:?}"),
        }
    }
}

/// Asks for a replay of `[start, start + length)` of `recording` onto
/// [`TARGET`] over the control streams; returns the replay id from the
/// answer.
fn replay(
    client: &mut Client<karyos_client::ipc::RemoteClient>,
    recording: u64,
    start: u64,
    length: u64,
) -> u64 {
    const CORRELATION: u64 = (0xC2 << 32) | 1;
    let mut requests = Requests(
        client
            .add_concurrent_publication("karyos:ipc", StreamId::new(REQUESTS))
            .unwrap(),
    );
    let mut responses = Responses(
        client
            .add_subscription("karyos:ipc", StreamId::new(RESPONSES))
            .unwrap(),
    );
    let mut out = vec![0u8; MAX_REQUEST];
    let length = ControlMessage::Replay(karyos_archive::control::Replay {
        correlation_id: CORRELATION,
        recording_id: recording,
        position: start,
        length,
        rate: ReplayRate::Full,
        target_stream_id: TARGET,
        target_channel: "karyos:ipc",
    })
    .encode(&mut out)
    .unwrap();
    let start = Instant::now();
    while !requests.send(&out[..length]) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "request not sent"
        );
        let _ = client.poll();
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut answer = vec![0u8; MAX_ANSWER];
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no replay answer"
        );
        let _ = client.poll();
        if let Some(read) = responses.next(&mut answer)
            && let Ok(ControlMessage::ControlResponse(response)) =
                ControlMessage::decode(&answer[..read])
            && response.correlation_id == CORRELATION
        {
            assert_eq!(response.code, ResponseCode::Ok, "{}", response.message);
            return response.id;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Reads `count` messages of replay `replay_id`'s target as a remote
/// subscriber that joins only now, after the answer.
fn read_replay(dir: &Path, replay_id: u64, count: u32) -> Vec<u32> {
    let mut client = karyos_client::ipc::attach(dir, Duration::from_secs(5), 16).unwrap();
    let key = StreamKey {
        stream_id: TARGET,
        session_id: replay_session_id(replay_id),
    };
    let _ = client
        .add_subscription(key, SubscriberRole::Required)
        .unwrap();
    let start = Instant::now();
    let mut grant = None;
    while grant.is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "no target grant");
        let _ = client.poll(usize::MAX, |completion| match completion.outcome {
            Outcome::Fetchable(fetchable) => grant = Some(fetchable),
            other => panic!("expected the target's grant, got {other:?}"),
        });
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut subscription = client.take_subscription(&grant.unwrap()).unwrap();
    let mut read = Vec::new();
    while read.len() < count as usize {
        assert!(start.elapsed() < Duration::from_secs(10), "read {read:?}");
        let _ = subscription.poll(
            |bytes, _| read.push(u32::from_le_bytes(bytes[..4].try_into().unwrap())),
            MessageLimit::new(16),
        );
        std::thread::yield_now();
    }
    read
}

/// The log written so far.
fn log(path: &Path) -> String {
    let mut text = String::new();
    std::fs::File::open(path)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// H3: a boot recording, a published stream, a live listing, the audit
/// trail, and the catalog across a restart.
#[test]
fn karyosd_records_at_boot_lists_live_and_keeps_the_catalog() {
    let dir = dir("run");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let first_log = dir.with_extension("first.log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &["--record", &format!("{STREAM}:{SESSION}")],
        &first_log,
    );
    let mut client = connect(&dir);
    let mut publication = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(STREAM))
        .unwrap();
    // The recording is the stream's required subscriber, so offers are
    // accepted once it has started.
    let (mut sent, start) = (0u32, Instant::now());
    while sent < MESSAGES {
        assert!(start.elapsed() < Duration::from_secs(10), "sent {sent}");
        let _ = client.poll();
        match publication.offer(&sent.to_le_bytes()) {
            Ok(_) => sent += 1,
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("offer: {error}"),
        }
    }
    // Listed until what it wrote is stable: the recorder has caught up
    // with every accepted message.
    let mut listing = list(&mut client);
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(10), "{listing:?}");
        std::thread::sleep(Duration::from_millis(50));
        let again = list(&mut client);
        let written = |listing: &Listing| {
            listing
                .recordings
                .first()
                .map(|recorded| match recorded.state {
                    RecordingState::Recording { written, .. } => written,
                    _ => 0,
                })
        };
        let stable = written(&again).is_some() && written(&again) == written(&listing);
        listing = again;
        if stable {
            break;
        }
    }
    assert_eq!(listing.recordings.len(), 1, "{listing:?}");
    let recorded = &listing.recordings[0];
    assert_eq!((recorded.stream_id, recorded.session_id), (STREAM, SESSION));
    assert!(
        matches!(recorded.state, RecordingState::Recording { .. }),
        "{:?}",
        recorded.state
    );
    let recording_id = recorded.recording_id;
    let RecordingState::Recording { written, .. } = recorded.state else {
        unreachable!()
    };
    // A replay of what was recorded, read by a subscriber that joins after
    // the answer: every message, in order.
    let replay_id = replay(
        &mut client,
        recording_id,
        recorded.start,
        written - recorded.start,
    );
    assert_eq!(
        read_replay(&dir, replay_id, MESSAGES),
        (0..MESSAGES).collect::<Vec<_>>()
    );
    client.remove_publication(publication);
    drop(client);
    assert!(daemon.stop().success());
    let text = log(&first_log);
    for line in [
        "boot recording started",
        "archive control stream granted",
        "archive request (requester half unauthenticated)",
        "archive request served",
        "boot recording stopped",
        "archive stopped",
    ] {
        assert!(text.contains(line), "{line:?} not in the log:\n{text}");
    }
    // A restart on the same archive lists the recording, stopped.
    let second_log = dir.with_extension("second.log");
    let mut daemon = Daemon::start(&dir, &archive, &[], &second_log);
    let mut client = connect(&dir);
    let listing = list(&mut client);
    assert_eq!(listing.recordings.len(), 1, "{listing:?}");
    assert_eq!(listing.recordings[0].recording_id, recording_id);
    assert!(
        matches!(listing.recordings[0].state, RecordingState::Stopped(_)),
        "{:?}",
        listing.recordings[0].state
    );
    drop(client);
    assert!(daemon.stop().success());
    for path in [&first_log, &second_log] {
        let _ = std::fs::remove_file(path);
    }
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A recording asked for below the free-space floor is refused and
/// logged; the daemon goes on.
#[test]
fn karyosd_refuses_a_boot_recording_below_its_free_space_floor() {
    let dir = dir("floor");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let path = dir.with_extension("log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--record",
            &format!("{STREAM}:{SESSION}"),
            // Later options win: no file system has this much free.
            "--archive-min-free",
            "1000000g",
        ],
        &path,
    );
    let client = connect(&dir);
    let start = Instant::now();
    while !log(&path).contains("boot recording refused") {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", log(&path));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(log(&path).contains("below its free-space floor"));
    drop(client);
    assert!(daemon.stop().success());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every requester the request stream admits can read the response stream
/// at once, beside the daemon's own requester for a boot recording: each
/// `ArchiveConnection` reads it as an optional reader, which takes a
/// spare-slot credit, and lists the recording through it.
#[test]
fn karyosd_admits_as_many_archive_connections_as_request_publishers() {
    use karyos_archive::client::connection::{ArchiveConnection, ControlStreams};
    use karyos_tools::daemon_archive::REQUEST_PUBLISHERS;

    let dir = dir("readers");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let path = dir.with_extension("log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &["--record", &format!("{STREAM}:{SESSION}")],
        &path,
    );
    let mut client = connect(&dir);
    // The daemon's requester may still hold its handles: one of each.
    let connections: Vec<_> = (1..REQUEST_PUBLISHERS)
        .map(|index| {
            ArchiveConnection::open(&mut client, ControlStreams::new(REQUESTS, RESPONSES))
                .unwrap_or_else(|error| panic!("connection {index}: {error}"))
        })
        .collect();
    // Each lists the boot recording.
    for (index, connection) in connections.into_iter().enumerate() {
        let (requests, responses) = connection.into_transports();
        let mut lister = RecordingLister::new(
            ListerConfig::new(0xD0 + u32::try_from(index).unwrap()),
            requests,
            responses,
        );
        lister.start();
        let start = Instant::now();
        let listing = loop {
            assert!(start.elapsed() < Duration::from_secs(10), "no listing");
            let _ = client.poll();
            match lister.poll() {
                ListPoll::Done(listing) => break listing,
                ListPoll::Pending => std::thread::sleep(Duration::from_millis(1)),
                other => panic!("listing: {other:?}"),
            }
        };
        assert_eq!(listing.recordings.len(), 1, "{listing:?}");
    }
    drop(client);
    assert!(daemon.stop().success());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The management agent lists a karyosd Archive's catalog over its
/// control streams, as an operator sees it: the boot recording, live.
#[test]
fn the_management_agent_lists_a_karyosd_archive() {
    use karyos_agent::catalog::{ArchiveStreams, CatalogConfig};
    use karyos_agent::{Agent, AgentConfig};

    let dir = dir("agent");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let path = dir.with_extension("log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &["--record", &format!("{STREAM}:{SESSION}")],
        &path,
    );
    // The socket answers: the daemon is up.
    drop(connect(&dir));
    let mut agent = Agent::new(
        AgentConfig::new(vec![dir.clone()])
            .with_attach_timeout(Duration::from_secs(5))
            .with_archive(
                dir.clone(),
                CatalogConfig::new(ArchiveStreams::new(REQUESTS, RESPONSES)).with_timing(
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                    Duration::from_millis(50),
                ),
            ),
    );
    let start = Instant::now();
    let catalog = loop {
        agent.refresh();
        let catalog = agent.view().drivers[0].catalog.clone().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no listing: {catalog:?}"
        );
        if catalog.listings > 0 && !catalog.recordings.is_empty() {
            break catalog;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(catalog.recordings.len(), 1, "{catalog:?}");
    let recorded = &catalog.recordings[0];
    assert_eq!((recorded.stream_id, recorded.session_id), (STREAM, SESSION));
    assert!(recorded.recording, "{recorded:?}");
    drop(agent);
    assert!(daemon.stop().success());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0088 (karyos#967): the management agent's retention backend holds,
/// purges and releases a karyosd Archive's recording through its control
/// streams, answered by the Archive's own retention engine: the hold is
/// evidenced, a purge under it is refused `legal_hold`, the release is
/// done, and with no purge policy configured a purge is refused
/// `no_policy`.
#[test]
fn the_retention_backend_holds_a_karyosd_recording() {
    use karyos_agent::archive_retention::ArchiveRetention;
    use karyos_agent::catalog::ArchiveStreams;
    use karyos_agent::retention::{RetentionBackend, RetentionReply};

    let dir = dir("retention");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let path = dir.with_extension("log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &["--record", &format!("{STREAM}:{SESSION}")],
        &path,
    );
    drop(connect(&dir));
    let mut backend = ArchiveRetention::new(dir.clone(), ArchiveStreams::new(REQUESTS, RESPONSES))
        .with_deadline(Duration::from_secs(10));
    let refused = |reason: &str| RetentionReply::Refused {
        code: 8,
        reason: reason.to_owned(),
    };
    let fmt = |reply: RetentionReply| format!("{reply:?}");
    assert_eq!(
        fmt(backend.hold(1, 1, 1000)),
        fmt(RetentionReply::Done { evidenced: true })
    );
    assert_eq!(
        fmt(backend.purge(1, 64, 2, 1000)),
        fmt(refused("legal_hold"))
    );
    assert_eq!(
        fmt(backend.release(1, 3, 1000)),
        fmt(RetentionReply::Done { evidenced: true })
    );
    assert_eq!(
        fmt(backend.purge(1, 64, 4, 1000)),
        fmt(refused("no_policy"))
    );
    assert!(daemon.stop().success());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1093: with `--archive-retain-for`, `--archive-purge`,
/// `--archive-min-copies` and `--archive-copy-location`, a karyosd
/// Archive's purges run through its retention policy over the control
/// streams: refused `legal_hold` under a hold, then `no_close_time` while
/// the recording records (ADR-0093).
#[test]
fn a_karyosd_retention_policy_refuses_an_early_purge() {
    use karyos_agent::archive_retention::ArchiveRetention;
    use karyos_agent::catalog::ArchiveStreams;
    use karyos_agent::retention::{RetentionBackend, RetentionReply};

    let dir = dir("policy");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let path = dir.with_extension("log");
    let location = "05".repeat(32);
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--record",
            &format!("{STREAM}:{SESSION}"),
            "--archive-copy-location",
            &location,
            "--archive-retain-for",
            "3600s",
            "--archive-purge",
            "manual",
            "--archive-min-copies",
            "1",
        ],
        &path,
    );
    drop(connect(&dir));
    let mut backend = ArchiveRetention::new(dir.clone(), ArchiveStreams::new(REQUESTS, RESPONSES))
        .with_deadline(Duration::from_secs(10));
    let refused = |reason: &str| RetentionReply::Refused {
        code: 8,
        reason: reason.to_owned(),
    };
    let fmt = |reply: RetentionReply| format!("{reply:?}");
    assert_eq!(
        fmt(backend.hold(1, 1, 1000)),
        fmt(RetentionReply::Done { evidenced: true })
    );
    assert_eq!(
        fmt(backend.purge(1, 64, 2, 1000)),
        fmt(refused("legal_hold"))
    );
    assert_eq!(
        fmt(backend.release(1, 3, 1000)),
        fmt(RetentionReply::Done { evidenced: true })
    );
    assert_eq!(
        fmt(backend.purge(1, 64, 4, 1000)),
        fmt(refused("no_close_time"))
    );
    assert!(daemon.stop().success());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One record's 18 words, as `karyos-tools calibrate append` arguments.
fn record_words(words: &[u64; karyos_trace::clocks::CALIBRATION_WORDS]) -> Vec<String> {
    words.iter().map(u64::to_string).collect()
}

/// The calibration journal end to end (karyos#991, #1065, #1128): a
/// `karyosd --archive-time-evidence --archive-calibration-journal` run
/// while a producer appends a synthetic calibration and UTC reference
/// record with `karyos-tools calibrate append`, then `karyos-catalog
/// verify --time-requirement` on its archive. The daemon has no recording
/// group, the only producer of time evidence entries (ADR-0098), so the
/// store it makes holds none and the verdict is `no_evidence`, never
/// `met`, and reported apart from the integrity outcome.
#[test]
fn karyosd_reports_no_time_evidence_without_a_group_from_its_calibration_journal() {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::{calibration_journal, time_evidence};
    use karyos_trace::clocks::utc::{Scale, Source, SyncState, UtcReference};
    use karyos_trace::clocks::{Calibration, ClockKey};
    use karyos_trace::journal::ObserverId;

    let dir = dir("calibration");
    let archive = dir.with_extension("archive");
    let journal = dir.with_extension("calibration-journal");
    let anchors = dir.with_extension("anchors");
    for path in [&archive, &journal, &anchors] {
        let _ = std::fs::remove_dir_all(path);
    }
    std::fs::create_dir_all(&archive).unwrap();
    std::fs::create_dir_all(&anchors).unwrap();
    let log_path = dir.with_extension("calibration.log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--record",
            &format!("{STREAM}:{SESSION}"),
            "--archive-time-evidence",
            "--archive-calibration-journal",
            journal.to_str().unwrap(),
        ],
        &log_path,
    );
    let client = connect(&dir);
    // The daemon made the store before its agent started.
    let entries_dir = time_evidence::entries_dir(&archive);
    assert!(entries_dir.is_dir(), "{}", entries_dir.display());

    // A synthetic calibration of a clock A to a UTC-traceable clock B, and
    // a UTC reference record of B, appended while the daemon runs.
    let clock = |domain| ClockKey {
        observer: ObserverId {
            driver: [1, 0],
            journal: 2,
        },
        domain,
        epoch: 1,
    };
    let calibration = Calibration {
        from: clock(3),
        to: clock(9),
        reference: 0,
        offset: 10,
        offset_uncertainty: 2,
        drift: 0,
        drift_uncertainty: 0,
        valid_from: 0,
        valid_to: u64::MAX / 4,
    }
    .encode()
    .unwrap();
    let reference = UtcReference {
        clock: clock(9),
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        bound: 100,
        valid_from: 0,
        valid_to: u64::MAX / 2,
        tick_fs: 1_000_000,
        scale: Scale::Tai,
        origin: 0,
        origin_scale_ns: 2_000_000_000_000_000_000,
        leap_table: 69,
        transform_uncertainty_ns: 0,
    }
    .encode()
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_karyos-tools"))
        .args(["calibrate", "append", "--journal"])
        .arg(&journal)
        .args(record_words(&calibration))
        .args(record_words(&reference))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    drop(client);
    assert!(daemon.stop().success());
    let text = log(&log_path);
    for line in ["boot recording started", "archive stopped"] {
        assert!(text.contains(line), "{line:?} not in the log:\n{text}");
    }

    // The journal the daemon was given holds both records, lossless.
    let records = calibration_journal::read(StdDisk, &journal).unwrap();
    assert_ne!(records.generation, 0);
    assert!(records.lossless);
    assert_eq!(records.records, [calibration, reference]);
    // No group, so no entry: the store is there and empty.
    assert_eq!(time_evidence::read_sealed(StdDisk, &archive).unwrap(), []);

    // The verdict, apart from integrity: no evidence, never met. With no
    // trust root the integrity evidence is untrusted (1), never an error.
    let verify = |json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"));
        command.arg("verify");
        if json {
            command.arg("--json");
        }
        command
            .args(["--time-requirement", "1000:1000", "--time-anchors"])
            .arg(format!("{}={}", "ab".repeat(32), anchors.display()))
            .arg(&archive)
            .output()
            .unwrap()
    };
    let output = verify(false);
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "{shown}");
    assert!(shown.ends_with("time verdict: no_evidence\n"), "{shown}");
    assert!(!shown.contains(" met\n"), "{shown}");
    assert!(!shown.contains("corruption"), "{shown}");
    let output = verify(true);
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(output.status.code(), Some(1), "{shown}");
    assert!(
        shown.contains("\"time\":{\"verdict\":\"no_evidence\",\"entries\":[],"),
        "{shown}"
    );
    assert!(shown.contains("\"untrusted_evidence\""), "{shown}");
    assert!(!shown.contains("\"met\""), "{shown}");

    let _ = std::fs::remove_file(&log_path);
    for path in [&archive, &journal, &anchors, &dir] {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// The environment variable that makes [`signer_process`] the Ed25519
/// signer program of the trace evidence test.
const SIGNER: &str = "KARYOSD_TEST_SIGNER";

/// The test signer's seed, and the authority's that endorses its key.
const SIGNER_SEED: [u8; 32] = [9; 32];
const AUTHORITY_SEED: [u8; 32] = [1; 32];
/// The Archive's identity in the trust file.
const ARCHIVE_ID: [u8; 32] = [0x42; 32];
/// The operator's anchor store location.
const OPERATOR: [u8; 32] = [0x0A; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Not a test of its own: with [`SIGNER`] set, this process is the
/// `--archive-signer` program (`<program> sign`): the head's signed bytes
/// in hex on standard input, the Ed25519 signature in hex on standard
/// output, a real signature with the test key.
#[test]
fn signer_process() {
    use std::io::{BufRead as _, Write as _};
    if std::env::var_os(SIGNER).is_none() {
        return;
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).unwrap();
    let line = line.trim();
    let bytes: Vec<u8> = (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
        .collect();
    let key = karyos_archive::integrity::test_key::TestKey::from_seed(SIGNER_SEED);
    let mut out = std::io::stdout().lock();
    // On a line of its own: the harness prints the test's name before it.
    writeln!(out, "\n{}", hex(&key.sign_bytes(&bytes))).unwrap();
    out.flush().unwrap();
}

/// Registers the signer's key in the integrity journal of `dir`, endorsed
/// by the authority, before the daemon opens it.
fn register_signer(dir: &Path) {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::journal::IntegrityJournal;
    use karyos_archive::integrity::ledger::Ledger;
    use karyos_archive::integrity::test_key::TestKey;
    use karyos_archive::integrity::trust::{
        Algorithm, Custody, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH, RegistryAction,
        RegistryEntry, TrustRoot, key_id,
    };
    std::fs::create_dir_all(dir).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    let authority = TestKey::from_seed(AUTHORITY_SEED);
    let public = TestKey::from_seed(SIGNER_SEED).public();
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::Declared,
        sequence: 0,
        key_id: key_id(&public),
        public,
        effective: u64::try_from(journal.records().unwrap().len()).unwrap(),
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&ARCHIVE_ID));
    let trust = TrustRoot {
        archive_id: ARCHIVE_ID,
        authorities: vec![authority.public()],
    };
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, dir, KEYS_FILE).unwrap();
    KeyRegistry::new(trust)
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
}

/// The last signed head of `dir`'s journal, and whether it covers the
/// journal's last record.
fn last_head(dir: &Path) -> (Option<karyos_archive::integrity::trust::SignedHead>, bool) {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::journal::read_records;
    use karyos_archive::integrity::ledger::read_entries;
    use karyos_archive::integrity::trust::{HEADS_FILE, SIGNED_HEAD_LENGTH, SignedHead};
    let (records, _) = read_records(&mut StdDisk, dir).unwrap();
    let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> = read_entries(&mut StdDisk, dir, HEADS_FILE).unwrap();
    let head = heads.last().map(|bytes| SignedHead::decode(bytes).unwrap());
    let covered = match (head, records.last()) {
        (Some(head), Some(last)) => head.head.counter >= last.counter,
        _ => false,
    };
    (head, covered)
}

/// Runs `karyos-tools` with `args`; returns its standard output, asserting
/// success.
fn tools(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_karyos-tools"))
        .args(args)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{args:?}: {out}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    out
}

/// The 18 words of the `record` line a calibrate tool printed.
fn printed_record(out: &str) -> Vec<String> {
    out.lines()
        .find_map(|line| line.strip_prefix("record "))
        .unwrap_or_else(|| panic!("no record in {out}"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// The granularity, in ns, the trace clock tests declare for the host
/// clock (`--archive-trace-clock`) and ask of it (the time requirement):
/// 1000, or the uncertainty this process's host clock stamps on its
/// records where that is larger. ADR-0117 (point 2) puts a record whose
/// own uncertainty is past the declared granularity out of session, and
/// that uncertainty is the step the process measured once
/// ([`karyos_trace::HostMonotonicClock::resolution`]): 10 to 30 ns where
/// the host's clock source is `tsc`, and 0.9 to 1.9 us where it is
/// `hpet`, either side of 1000 ns from one process to the next
/// (karyos#1374). The traced client of these tests ([`Traced`]) is in
/// this process and is the only one that stamps records (their daemon
/// has no `--trace-network`, with which it would stamp its network
/// journals by its own measurement), so on any clock source the records
/// are within what is declared, as an operator's declaration has to be
/// for every process that stamps them.
fn trace_granularity_ns() -> u64 {
    karyos_trace::HostMonotonicClock::resolution().max(1_000)
}

/// `calibrate realtime --from monotonic --epoch boot` of the trace clock
/// (domain 5), valid `extension_ms` past its reads, appended to `journal`;
/// retried when a slew within the run refuses it. Returns its validity's
/// end, in ns of `CLOCK_MONOTONIC`.
fn calibrate_monotonic(journal: &Path, extension_ms: u64) -> u64 {
    use karyos_trace::clocks::record::ClockRecord;
    for _ in 0..10 {
        let output = Command::new(env!("CARGO_BIN_EXE_karyos-tools"))
            .args([
                "calibrate",
                "realtime",
                "--from",
                "monotonic",
                "--source-domain",
                "5",
                "--epoch",
                "boot",
                "--reads",
                "256",
                "--interval-us",
                "100",
                "--extension-ms",
                &extension_ms.to_string(),
            ])
            .output()
            .unwrap();
        if !output.status.success() {
            continue;
        }
        let words = printed_record(&String::from_utf8_lossy(&output.stdout));
        let mut append = vec![
            "calibrate",
            "append",
            "--journal",
            journal.to_str().unwrap(),
        ];
        append.extend(words.iter().map(String::as_str));
        let _ = tools(&append);
        // Printed in hex with `0x`.
        let parsed: Vec<u64> = words
            .iter()
            .map(|word| u64::from_str_radix(word.trim_start_matches("0x"), 16).unwrap())
            .collect();
        let Ok(ClockRecord::Calibration(calibration)) =
            ClockRecord::decode(&parsed.try_into().unwrap())
        else {
            panic!("not a calibration");
        };
        return calibration.valid_to;
    }
    panic!("calibrate realtime refused every run");
}

/// `calibrate utc --epoch boot` from a synthetic synchronised chrony
/// state sampled now, valid `window_ms`, appended to `journal`.
fn reference_now(journal: &Path, tracking: &Path, window_ms: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_string();
    let out = tools(&[
        "calibrate",
        "utc",
        "--tracking",
        tracking.to_str().unwrap(),
        "--sampled-at-ns",
        &now,
        "--window-ms",
        &window_ms.to_string(),
        "--epoch",
        "boot",
    ]);
    let words = printed_record(&out);
    let mut append = vec![
        "calibrate",
        "append",
        "--journal",
        journal.to_str().unwrap(),
    ];
    append.extend(words.iter().map(String::as_str));
    let _ = tools(&append);
}

/// Waits until `CLOCK_MONOTONIC` is past `instant`.
fn monotonic_past(instant: u64) {
    while karyos_sys::host_clock::host_monotonic_ns() <= instant {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A publication of stream [`STREAM`] traced by a `TraceAgent` with the
/// host clock, through a trace journal of the daemon in `dir`.
struct Traced {
    client: karyos_client::ipc::RemoteClient,
    publication: karyos_client::ClientPublication<SharedTerms>,
}

impl Traced {
    fn new(dir: &Path) -> Self {
        Self::with_clock(dir, karyos_trace::HostMonotonicClock::new(1))
    }

    /// As [`Traced::new`], its agent stamping with `clock`: a clock of
    /// domain 1 whose provenance is `HostMonotonic`, as the journal's
    /// facts say.
    fn with_clock<C: karyos_trace::TraceClock + 'static>(dir: &Path, clock: C) -> Self {
        use karyos_sys::record_journal::JournalLayout;
        use karyos_trace::{
            BufferedIds, ClockProvenance, OsRandom, RECORD_WORDS, Sampling, TraceAgent,
            journal::ObserverId, trace_writer,
        };
        // Once the daemon's socket answers.
        let start = Instant::now();
        let mut client = loop {
            match karyos_client::ipc::attach(dir, Duration::from_secs(5), 16) {
                Ok(client) => break client,
                Err(error) => {
                    assert!(start.elapsed() < Duration::from_secs(10), "attach: {error}");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        let key = StreamKey {
            stream_id: STREAM,
            session_id: SESSION,
        };
        let _ = client.add_publication(key, false).unwrap();
        let start = Instant::now();
        let mut grant = None;
        while grant.is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "no grant");
            let _ = client.poll(usize::MAX, |completion| match completion.outcome {
                Outcome::Fetchable(fetchable) => grant = Some(fetchable),
                other => panic!("expected a grant, got {other:?}"),
            });
            std::thread::sleep(Duration::from_millis(1));
        }
        let grant = grant.unwrap();
        let layout = JournalLayout {
            capacity: 1024,
            payload_words: RECORD_WORDS,
            drop_ranges: 2,
        };
        let _ = client
            .trace_journal(
                layout,
                grant.registration,
                ClockProvenance::HostMonotonic.word(),
            )
            .unwrap();
        let mut fetchable = None;
        while fetchable.is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "no journal");
            let _ = client.poll(usize::MAX, |completion| match completion.outcome {
                Outcome::FetchableJournal(journal) => fetchable = Some(journal),
                other => panic!("expected a journal, got {other:?}"),
            });
            std::thread::sleep(Duration::from_millis(1));
        }
        let (number, raw) = client
            .take_journal(&fetchable.unwrap())
            .unwrap()
            .into_parts();
        let instance = client.instance();
        let driver = [(instance >> 64) as u64, instance as u64];
        let writer = trace_writer(
            raw,
            ObserverId {
                driver,
                journal: number,
            },
            1,
        )
        .unwrap();
        let agent = TraceAgent::new(
            Sampling::All,
            BufferedIds::new(4096, OsRandom).unwrap(),
            clock,
            writer,
        );
        let identity = karyos_client::PublicationIdentity {
            driver,
            registration: grant.registration,
            stream_id: STREAM,
            session_id: SESSION,
            incarnation: 1,
        };
        let publication = client
            .take_publication(&grant)
            .unwrap()
            .with_trace(Box::new(agent), identity);
        Self {
            client,
            publication,
        }
    }

    /// Offers one untraced message, once the recording takes it: the
    /// stream is recorded before any observation is made.
    fn connected(&mut self) {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(10), "not recorded");
            let _ = self.client.poll(usize::MAX, |_| {});
            if let Ok(karyos_client::OfferOutcome::Accepted { .. }) = self.publication.offer(b"x") {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Offers `count` traced messages, each once the recording takes it.
    fn publish(&mut self, count: u32) {
        let start = Instant::now();
        let mut sent = 0;
        while sent < count {
            assert!(start.elapsed() < Duration::from_secs(10), "sent {sent}");
            let _ = self.client.poll(usize::MAX, |_| {});
            let decision = self.publication.trace_message(None);
            match self
                .publication
                .offer_with_trace(&sent.to_le_bytes(), &decision)
            {
                Ok(karyos_client::OfferOutcome::Accepted { .. }) => sent += 1,
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

/// The host clock of a traced client whose observations state the
/// uncertainty a test sets, in ns, in place of the step the process
/// measured; otherwise [`karyos_trace::HostMonotonicClock`], provenance
/// and all.
struct StatedUncertainty {
    clock: karyos_trace::HostMonotonicClock,
    uncertainty: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl karyos_trace::TraceClock for StatedUncertainty {
    fn now(&mut self) -> karyos_trace::ObservedTime {
        karyos_trace::ObservedTime {
            uncertainty: self.uncertainty.load(std::sync::atomic::Ordering::Relaxed),
            ..self.clock.now()
        }
    }

    fn provenance(&self) -> karyos_trace::ClockProvenance {
        self.clock.provenance()
    }
}

/// ADR-0117 end to end (karyos#991, #1065, #1128): a karyosd with a real
/// Ed25519 signer, a trust file and the calibration journal records its
/// trace journal as an Archive recording while a client traced with the
/// host clock publishes across a calibration boundary; the calibrations
/// (C1, C2 across the boundary, a later C3) and UTC references come from
/// `karyos-tools calibrate realtime --from monotonic --epoch boot` and
/// `calibrate utc --epoch boot`. After the stop, the heads are signed (the
/// daemon restarted until they are) and anchored by the operator, and
/// `karyos-catalog verify --trust --anchors --time-requirement` exits 0
/// with entries citing both calibrations, each `met`, and no uncovered
/// range; a stricter requirement is `not_met`.
#[test]
fn karyosd_records_its_trace_journal_with_time_evidence() {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::anchor::{LedgerAnchorStore, publish_due};
    use karyos_archive::integrity::time_evidence::{NO_BOUND, entries_dir, read_sealed};

    if no_time_identity() {
        return;
    }
    let dir = dir("trace-evidence");
    let root = dir.with_extension("root");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let archive = root.join("archive");
    let journal = root.join("calibrations");
    let anchors = root.join("anchors");
    let time_anchors = root.join("time-anchors");
    for path in [&archive, &anchors, &time_anchors] {
        std::fs::create_dir_all(path).unwrap();
    }
    register_signer(&archive);
    register_signer(&entries_dir(&archive));
    let authority = karyos_archive::integrity::test_key::TestKey::from_seed(AUTHORITY_SEED);
    let trust = root.join("trust");
    std::fs::write(
        &trust,
        format!(
            "archive {}\nauthority {}\njournal 0\ntime-journal 1\n",
            hex(&ARCHIVE_ID),
            hex(&authority.public())
        ),
    )
    .unwrap();
    let signer = root.join("signer.sh");
    std::fs::write(
        &signer,
        format!(
            "#!/bin/sh\n{SIGNER}=1 \"{}\" --exact signer_process --nocapture --test-threads=1 2>/dev/null | grep -E '^[0-9a-f]{{128}}$'\n",
            std::env::current_exe().unwrap().display()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&signer, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tracking = root.join("tracking");
    std::fs::write(
        &tracking,
        "A29FC87B,ntp.example,2,1700000000.0,0.000001,0,0,0,0.001,0.002,0.0001,0.0002,64,Normal\n",
    )
    .unwrap();
    let public =
        hex(&karyos_archive::integrity::test_key::TestKey::from_seed(SIGNER_SEED).public());
    let signing = [
        "--archive-signer",
        signer.to_str().unwrap(),
        "--archive-signer-key",
        &public,
        "--archive-trust",
        trust.to_str().unwrap(),
        "--archive-time-evidence",
        "--archive-calibration-journal",
        journal.to_str().unwrap(),
    ];
    let record = format!("{STREAM}:{SESSION}");
    let granularity = trace_granularity_ns();
    let trace_clock = format!("5:boot:{granularity}");
    let requirement = format!("5:1000000000:{granularity}");
    let mut args: Vec<&str> = vec!["--record", &record];
    args.extend(signing);
    args.extend([
        "--archive-trace-record",
        "50:1",
        "--archive-trace-clock",
        &trace_clock,
        "--archive-time-requirement",
        &requirement,
        // Longer than this test's feed takes to publish past a range: the
        // ranges are produced while the daemon runs (karyos#1390).
        "--archive-calibration-wait",
        "30s",
        "--archive-seal-interval",
        "200ms",
    ]);
    let log_path = root.join("first.log");
    let mut daemon = Daemon::start(&dir, &archive, &args, &log_path);
    let mut traced = Traced::new(&dir);
    // The recording of the stream is attached before the calibrations,
    // and nothing is observed before C1.
    traced.connected();

    // C1 and a UTC reference valid over the whole run, then traffic
    // within C1.
    reference_now(&journal, &tracking, 60_000);
    let c1 = calibrate_monotonic(&journal, 5_000);
    traced.publish(20);
    assert!(karyos_sys::host_clock::host_monotonic_ns() < c1, "C1 ended");
    // The boundary: C2 starts after C1 ends; traffic within C2.
    monotonic_past(c1);
    let c2 = calibrate_monotonic(&journal, 5_000);
    traced.publish(20);
    assert!(karyos_sys::host_clock::host_monotonic_ns() < c2, "C2 ended");
    // The later records: C3 and a UTC reference past every observation.
    monotonic_past(c2);
    let _ = calibrate_monotonic(&journal, 5_000);
    reference_now(&journal, &tracking, 10_000);
    std::thread::sleep(Duration::from_millis(1_500));
    drop(traced);
    assert!(daemon.stop().success(), "{}", log(&log_path));
    let text = log(&log_path);
    assert!(text.contains("trace mirror published"), "{text}");
    // Every record is in session: neither line of the records past the
    // declared granularity (karyos#1377).
    assert!(
        !text.contains(PAST_FIRST) && !text.contains(PAST_TOTALS),
        "{text}"
    );

    // The clean shutdown waited for the last heads' signatures: the
    // operator's anchors cover them, with no second run.
    for journal_dir in [archive.clone(), entries_dir(&archive)] {
        assert!(
            last_head(&journal_dir).1,
            "{} is not signed",
            journal_dir.display()
        );
    }
    for (journal_dir, store) in [
        (archive.clone(), &anchors),
        (entries_dir(&archive), &time_anchors),
    ] {
        let (Some(head), true) = last_head(&journal_dir) else {
            panic!("{} is not covered", journal_dir.display());
        };
        let mut anchored = LedgerAnchorStore::open(StdDisk, store, OPERATOR).unwrap();
        publish_due(
            &mut anchored,
            None,
            Some(&head),
            std::num::NonZeroU64::new(1).unwrap(),
        )
        .unwrap()
        .unwrap();
    }

    // Two entries cite different calibrations, each bounded.
    let entries = read_sealed(StdDisk, &archive).unwrap();
    let bounded: Vec<_> = entries
        .iter()
        .filter(|entry| entry.bound_max_ns != NO_BOUND)
        .collect();
    let mut digests: Vec<[u8; 32]> = bounded.iter().map(|entry| entry.calibration).collect();
    digests.sort_unstable();
    digests.dedup();
    assert!(digests.len() >= 2, "{entries:#?}");

    let verify = |requirement: Option<&str>| {
        let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
            .arg("verify")
            .arg(&archive)
            .arg("--trust")
            .arg(&trust)
            .arg("--anchors")
            .arg(format!("{}={}", hex(&OPERATOR), anchors.display()))
            .args(
                requirement
                    .map(|requirement| ["--time-requirement", requirement])
                    .into_iter()
                    .flatten(),
            )
            .arg("--time-anchors")
            .arg(format!("{}={}", hex(&OPERATOR), time_anchors.display()))
            .output()
            .unwrap();
        (
            output.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    };
    // No --time-requirement: the recording carries the operator's
    // requirement for clock domain 5 (karyos#1128).
    let (code, shown) = verify(None);
    assert!(
        shown.contains(&format!(
            "clock domain 5: declared 1000000000:{granularity}, applied 1000000000:{granularity} (recorded)"
        )),
        "{shown}"
    );
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains("past the declared granularity"), "{shown}");
    for entry in &bounded {
        let [.., domain, epoch] = entry.clock;
        let line = format!(
            "time recording {} [{}, {}) clock {domain}:{epoch} met",
            entry.recording, entry.start, entry.end
        );
        assert!(shown.contains(&line), "{line:?} not in\n{shown}");
    }
    assert!(!shown.contains("uncovered"), "{shown}");
    assert!(!shown.contains(" loss "), "{shown}");
    assert!(shown.ends_with("time verdict: met\n"), "{shown}");
    // A stricter requirement: 1 ns of divergence.
    // The verifier's own, stricter requirement overrides it.
    let (code, shown) = verify(Some(&format!("1:{granularity}")));
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(&format!(
            "declared 1000000000:{granularity}, applied 1:{granularity} (--time-requirement)"
        )),
        "{shown}"
    );
    assert!(!shown.contains("looser"), "{shown}");
    assert!(shown.ends_with("time verdict: not_met\n"), "{shown}");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0117 point 2, asserted on purpose on every host (karyos#1374): a
/// record whose own uncertainty is past the declared granularity is out
/// of session and gets no evidence, with everything else evidence needs
/// in place. One client publishes within one calibration and one UTC
/// reference, first with observations that state exactly the declared
/// granularity, then with observations that state 1 ns more; the later
/// calibration and reference reach past them all. The first records get
/// entries of the declared clock, bounded; the others get entries of no
/// clock, `no_evidence`, and so `karyos-catalog verify` reports their
/// ranges and never the verdict `met`.
#[test]
fn a_record_past_the_declared_granularity_gets_no_evidence() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::anchor::LedgerAnchorStore;
    use karyos_archive::integrity::time_evidence::{Entry, NO_BOUND, read_sealed};

    if no_time_identity() {
        return;
    }
    let dir = dir("past-granularity");
    let root = dir.with_extension("root");
    let _ = std::fs::remove_dir_all(&root);
    let archive = root.join("archive");
    let journal = root.join("calibrations");
    let time_anchors = root.join("time-anchors");
    for path in [&archive, &time_anchors] {
        std::fs::create_dir_all(path).unwrap();
    }
    // The entries' anchor store must be there for verify to read it.
    drop(LedgerAnchorStore::open(StdDisk, &time_anchors, OPERATOR).unwrap());
    let tracking = root.join("tracking");
    std::fs::write(
        &tracking,
        "A29FC87B,ntp.example,2,1700000000.0,0.000001,0,0,0,0.001,0.002,0.0001,0.0002,64,Normal\n",
    )
    .unwrap();
    let record = format!("{STREAM}:{SESSION}");
    let granularity = trace_granularity_ns();
    let trace_clock = format!("5:boot:{granularity}");
    let log_path = root.join("daemon.log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--record",
            &record,
            "--archive-time-evidence",
            "--archive-calibration-journal",
            journal.to_str().unwrap(),
            "--archive-trace-record",
            "50:1",
            "--archive-trace-clock",
            &trace_clock,
            // Longer than this test's feed takes to publish past a range:
            // the ranges are produced while the daemon runs
            // (karyos#1390).
            "--archive-calibration-wait",
            "30s",
            "--archive-seal-interval",
            "200ms",
        ],
        &log_path,
    );
    let uncertainty = Arc::new(AtomicU64::new(granularity));
    let mut traced = Traced::with_clock(
        &dir,
        StatedUncertainty {
            clock: karyos_trace::HostMonotonicClock::new(1),
            uncertainty: Arc::clone(&uncertainty),
        },
    );
    traced.connected();

    // One calibration and one UTC reference valid over every record.
    reference_now(&journal, &tracking, 60_000);
    let c1 = calibrate_monotonic(&journal, 5_000);
    // Within the granularity, then 1 ns past it.
    traced.publish(20);
    uncertainty.store(granularity + 1, Ordering::Relaxed);
    traced.publish(20);
    assert!(karyos_sys::host_clock::host_monotonic_ns() < c1, "C1 ended");
    // The later records, past every observation.
    monotonic_past(c1);
    let _ = calibrate_monotonic(&journal, 5_000);
    reference_now(&journal, &tracking, 10_000);
    std::thread::sleep(Duration::from_millis(1_500));
    drop(traced);
    // karyos#1377: the trace recording is stopped over the control
    // streams while karyosd runs. A record is reported when its entry is
    // produced, so once its range is sealed and the journal has published
    // past it: the first line while the recording runs (karyos#1390), the
    // totals at its stop, and this stop is one. Both lines are waited for
    // before the daemon's own stop, so they come from the reading in the
    // daemon's cycle; the reading at its shutdown, which writes the
    // totals of a recording the daemon's stop ends, cannot stand in for
    // it here.
    let mut control = connect(&dir);
    let listing = list(&mut control);
    let trace_recording = listing
        .recordings
        .iter()
        .find(|recorded| recorded.stream_id == 50)
        .map(|recorded| recorded.recording_id)
        .unwrap_or_else(|| panic!("{listing:?}"));
    stop_recording(&mut control, trace_recording);
    until(
        &mut daemon,
        &log_path,
        "the totals of the stopped trace recording",
        || log(&log_path).contains(PAST_TOTALS),
    );
    let running = log(&log_path);
    assert!(
        running.find(PAST_FIRST) < running.find(PAST_TOTALS),
        "{running}"
    );
    drop(control);
    assert!(daemon.stop().success(), "{}", log(&log_path));

    // karyosd says so twice and no more, whatever the 20 records: the
    // first of them with what it states, then the recording's totals;
    // the daemon's own stop writes neither again.
    let text = log(&log_path);
    let lines =
        |what: &str| -> Vec<&str> { text.lines().filter(|line| line.contains(what)).collect() };
    let (first, totals) = (lines(PAST_FIRST), lines(PAST_TOTALS));
    assert_eq!((first.len(), totals.len()), (1, 1), "{text}");
    assert!(text.find(PAST_FIRST) < text.find(PAST_TOTALS), "{text}");
    let past = granularity + 1;
    for field in [
        "WARN".to_owned(),
        "clock_domain=5".to_owned(),
        format!("granularity_ns={granularity} "),
        format!("uncertainty_ns={past}"),
    ] {
        assert!(first[0].contains(&field), "{field:?} not in {text}");
    }
    for field in [
        "WARN".to_owned(),
        "clock_domain=5".to_owned(),
        format!("granularity_ns={granularity} "),
        "records=20 ".to_owned(),
        format!("largest_uncertainty_ns={past} "),
        "stopped=true".to_owned(),
    ] {
        assert!(totals[0].contains(&field), "{field:?} not in {text}");
    }

    let entries = read_sealed(StdDisk, &archive).unwrap();
    let (bounded, unbounded): (Vec<&Entry>, Vec<&Entry>) = entries
        .iter()
        .partition(|entry| entry.bound_max_ns != NO_BOUND);
    // The records within the granularity: the declared clock, bounded.
    assert!(!bounded.is_empty(), "{entries:#?}");
    for entry in &bounded {
        assert_eq!(entry.clock[..4], [0, 0, 0, 5], "{entries:#?}");
        assert_eq!(entry.granularity, granularity, "{entries:#?}");
        assert_ne!(entry.calibration, [0; 32], "{entries:#?}");
    }
    // The records past it: no clock, no calibration, no bound, and after
    // the others in the recording.
    assert!(!unbounded.is_empty(), "{entries:#?}");
    let within_end = bounded.iter().map(|entry| entry.end).max().unwrap_or(0);
    for entry in &unbounded {
        assert_eq!(entry.clock, [0; 5], "{entries:#?}");
        assert_eq!(entry.calibration, [0; 32], "{entries:#?}");
        assert_eq!(entry.bound_min_ns, NO_BOUND, "{entries:#?}");
        assert!(entry.start >= within_end, "{entries:#?}");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
        .arg("verify")
        .arg(&archive)
        .arg("--time-requirement")
        .arg(format!("1000000000:{granularity}"))
        .arg("--time-anchors")
        .arg(format!("{}={}", hex(&OPERATOR), time_anchors.display()))
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    for entry in &unbounded {
        let line = format!(
            "time recording {} [{}, {}) clock 0:0 no_evidence",
            entry.recording, entry.start, entry.end
        );
        assert!(
            shown.contains(&line),
            "{line:?} not in\n{shown}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(shown.contains("time verdict: no_evidence"), "{shown}");
    assert!(!shown.contains("time verdict: met"), "{shown}");
    // And verify names the reason, from the recording's own bytes
    // (karyos#1377).
    let recording = unbounded[0].recording;
    assert!(
        shown.contains(&format!(
            "time recording {recording} clock domain 5: 20 records state an uncertainty past \
             the declared granularity of {granularity} ns, the largest {past} ns: out of \
             session, no_evidence"
        )),
        "{shown}"
    );
    assert!(
        shown.contains("time verdict: no_evidence (20 records past the declared granularity)"),
        "{shown}"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What `karyosd` logs, once, when its start found no calibration of the
/// declared trace clock newer than the calibration wait in the
/// calibration journal (karyos#1390).
const STALE_FEED: &str =
    "the calibration journal held no calibration of the trace clock newer than";

/// The bytes of the files under `path`, 0 when it does not exist.
fn bytes_under(path: &Path) -> u64 {
    let mut bytes = 0;
    let mut pending = vec![path.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(read) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in read.flatten() {
            match entry.metadata() {
                Ok(meta) if meta.is_dir() => pending.push(entry.path()),
                Ok(meta) => bytes += meta.len(),
                Err(_) => {}
            }
        }
    }
    bytes
}

/// A `karyosd` with a trace recording, a declared trace clock (domain 5)
/// and a calibration journal, as the tests of karyos#1390 start it: its
/// directories under `root`, which is made new.
struct TraceClocked {
    dir: PathBuf,
    root: PathBuf,
    archive: PathBuf,
    journal: PathBuf,
    tracking: PathBuf,
    time_anchors: PathBuf,
    granularity: u64,
    /// The daemon's arguments past [`Daemon::start`]'s own.
    args: Vec<String>,
}

impl TraceClocked {
    /// The directories of the test `name` and the arguments, with `extra`
    /// after them.
    fn new(name: &str, extra: &[&str]) -> Self {
        use karyos_archive::disk::StdDisk;
        use karyos_archive::integrity::anchor::LedgerAnchorStore;

        let dir = dir(name);
        let root = dir.with_extension("root");
        let _ = std::fs::remove_dir_all(&root);
        let archive = root.join("archive");
        let journal = root.join("calibrations");
        let time_anchors = root.join("time-anchors");
        for path in [&archive, &time_anchors] {
            std::fs::create_dir_all(path).unwrap();
        }
        // The entries' anchor store must be there for verify to read it.
        drop(LedgerAnchorStore::open(StdDisk, &time_anchors, OPERATOR).unwrap());
        let tracking = root.join("tracking");
        std::fs::write(
            &tracking,
            "A29FC87B,ntp.example,2,1700000000.0,0.000001,0,0,0,0.001,0.002,0.0001,0.0002,64,Normal\n",
        )
        .unwrap();
        let granularity = trace_granularity_ns();
        let mut args: Vec<String> = [
            "--record",
            &format!("{STREAM}:{SESSION}"),
            "--archive-time-evidence",
            "--archive-calibration-journal",
            journal.to_str().unwrap(),
            "--archive-trace-record",
            "50:1",
            "--archive-trace-clock",
            &format!("5:boot:{granularity}"),
        ]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        Self {
            dir,
            root,
            archive,
            journal,
            tracking,
            time_anchors,
            granularity,
            args,
        }
    }

    /// Starts the daemon on the driver directory `dir`, its log in `log`.
    fn start(&self, dir: &Path, log: &Path) -> Daemon {
        let args: Vec<&str> = self.args.iter().map(String::as_str).collect();
        Daemon::start(dir, &self.archive, &args, log)
    }

    /// `karyos-catalog verify --time-requirement` of the archive, as
    /// anyone runs it: its standard output.
    fn verify(&self) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
            .arg("verify")
            .arg(&self.archive)
            .arg("--time-requirement")
            .arg(format!("1000000000:{}", self.granularity))
            .arg("--time-anchors")
            .arg(format!(
                "{}={}",
                hex(&OPERATOR),
                self.time_anchors.display()
            ))
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The id of the trace recording of the running daemon.
    fn trace_recording(&self) -> u64 {
        let mut control = connect(&self.dir);
        let listing = list(&mut control);
        listing
            .recordings
            .iter()
            .find(|recorded| recorded.stream_id == 50)
            .map(|recorded| recorded.recording_id)
            .unwrap_or_else(|| panic!("{listing:?}"))
    }

    fn remove(&self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// karyos#1390: the trace recording gets its time evidence, and the
/// first warning of a record past the declared granularity
/// (karyos#1377), while `karyosd` runs. Its trace recording is durable at
/// each seal interval, so its records are sealed within about two of
/// them, and their entries are produced once the calibration journal has
/// published past them. One client publishes within one calibration and
/// one UTC reference, observations that state the declared granularity
/// and then observations that state 1 ns more; the later calibration and
/// reference follow. The entries reach the time evidence store and the
/// warning the log before anything stops the recording or the daemon;
/// the totals, which follow a stop, are not there yet. When the trace
/// recording was durable per segment of 128 MiB, a run of this size had
/// neither before its stop, and a daemon that was killed had none at
/// all.
#[test]
fn the_trace_recording_gets_its_time_evidence_while_karyosd_runs() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::time_evidence::{Entry, NO_BOUND, entries_dir, read_sealed};

    if no_time_identity() {
        return;
    }
    // The wait is longer than this test's feed takes to publish past a
    // range, on a host however slow.
    let run = TraceClocked::new(
        "evidence-while-running",
        &[
            "--archive-calibration-wait",
            "30s",
            "--archive-seal-interval",
            "200ms",
        ],
    );
    let (archive, journal, tracking) = (&run.archive, &run.journal, &run.tracking);
    let log_path = run.root.join("daemon.log");
    let granularity = run.granularity;
    let mut daemon = run.start(&run.dir, &log_path);
    let uncertainty = Arc::new(AtomicU64::new(granularity));
    let mut traced = Traced::with_clock(
        &run.dir,
        StatedUncertainty {
            clock: karyos_trace::HostMonotonicClock::new(1),
            uncertainty: Arc::clone(&uncertainty),
        },
    );
    traced.connected();

    // One calibration and one UTC reference valid over every record.
    reference_now(journal, tracking, 60_000);
    let c1 = calibrate_monotonic(journal, 5_000);
    let evidence = entries_dir(archive);
    let before = bytes_under(&evidence);
    // Within the granularity, then 1 ns past it.
    traced.publish(20);
    uncertainty.store(granularity + 1, Ordering::Relaxed);
    traced.publish(20);
    assert!(karyos_sys::host_clock::host_monotonic_ns() < c1, "C1 ended");
    // The later records, past every observation.
    monotonic_past(c1);
    let _ = calibrate_monotonic(journal, 5_000);
    reference_now(journal, tracking, 10_000);

    // While the daemon runs and the recording is active: the entries in
    // the store, and the first line.
    until(
        &mut daemon,
        &log_path,
        "time evidence entries of the trace recording while karyosd runs",
        || bytes_under(&evidence) > before,
    );
    until(
        &mut daemon,
        &log_path,
        "the first record past the granularity while karyosd runs",
        || log(&log_path).contains(PAST_FIRST),
    );
    let running = log(&log_path);
    assert!(!running.contains(PAST_TOTALS), "{running}");
    // No calibration journal existed when this daemon started, and its
    // first cycle said so, once.
    assert_eq!(
        running
            .lines()
            .filter(|line| line.contains(STALE_FEED))
            .count(),
        1,
        "{running}"
    );
    let active = run.trace_recording();
    drop(traced);
    assert!(daemon.stop().success(), "{}", log(&log_path));

    // Once each, whatever the 20 records; the totals at the daemon's stop.
    let text = log(&log_path);
    let lines =
        |what: &str| -> Vec<&str> { text.lines().filter(|line| line.contains(what)).collect() };
    let (first, totals) = (lines(PAST_FIRST), lines(PAST_TOTALS));
    assert_eq!((first.len(), totals.len()), (1, 1), "{text}");
    for line in [first[0], totals[0]] {
        assert!(line.contains(&format!("recording={active} ")), "{text}");
    }
    assert!(totals[0].contains("records=20 "), "{text}");
    // The records within the granularity have entries of the declared
    // clock, bounded; the others entries of no clock.
    let entries = read_sealed(StdDisk, archive).unwrap();
    let (bounded, unbounded): (Vec<&Entry>, Vec<&Entry>) = entries
        .iter()
        .partition(|entry| entry.bound_max_ns != NO_BOUND);
    assert!(!bounded.is_empty() && !unbounded.is_empty(), "{entries:#?}");
    for entry in &bounded {
        assert_eq!(entry.recording, active, "{entries:#?}");
        assert_eq!(entry.clock[..4], [0, 0, 0, 5], "{entries:#?}");
    }
    run.remove();
}

/// karyos#1390, with the recovery seals of karyos#1391: what a kill
/// leaves of the trace recording once it has seals, and what the next
/// start makes of it. Three batches, or more if the kill has to wait for
/// an unsealed tail: the first has its later calibration
/// and reference, so its entries are produced while the daemon runs; the
/// second is sealed and waits for a calibration that never comes; the
/// third is recorded and not yet sealed at `SIGKILL`.
///
/// After the kill `karyos-catalog verify --time-requirement` reports the
/// first batch by its entries and the second `uncovered no_evidence`:
/// sealed without entries, and never backfilled (ADR-0117 point 9). The
/// next start seals whatever the kill left unsealed, as that start found
/// it, and produces nothing for the earlier run: verify then reports the
/// same entries, and every byte of the recording past them `uncovered
/// no_evidence`, none of it `unsealed`. The daemon carries the
/// operator's time requirement, as a recording must for verify to name
/// its uncovered ranges.
#[test]
fn a_kill_keeps_the_trace_entries_produced_and_reports_the_rest_uncovered() {
    if no_time_identity() {
        return;
    }
    let granularity = trace_granularity_ns();
    let run = TraceClocked::new(
        "evidence-after-a-kill",
        &[
            "--archive-time-requirement",
            &format!("5:1000000000:{granularity}"),
            "--archive-calibration-wait",
            "30s",
            "--archive-seal-interval",
            "200ms",
        ],
    );
    let (archive, journal, tracking) = (&run.archive, &run.journal, &run.tracking);
    let log_path = run.root.join("first.log");
    let mut daemon = run.start(&run.dir, &log_path);
    let mut traced = Traced::new(&run.dir);
    traced.connected();

    // The first batch, within one calibration, then the later records.
    reference_now(journal, tracking, 60_000);
    let c1 = calibrate_monotonic(journal, 5_000);
    let evidence = karyos_archive::integrity::time_evidence::entries_dir(archive);
    let before = bytes_under(&evidence);
    traced.publish(20);
    assert!(karyos_sys::host_clock::host_monotonic_ns() < c1, "C1 ended");
    monotonic_past(c1);
    let _ = calibrate_monotonic(journal, 5_000);
    reference_now(journal, tracking, 10_000);
    until(
        &mut daemon,
        &log_path,
        "the entries of the first batch while karyosd runs",
        || bytes_under(&evidence) > before,
    );
    let recording = run.trace_recording();
    // The second batch: sealed while the daemon runs, each seal one more
    // record of the integrity journal, and no calibration after it.
    let sealed = |archive: &Path| {
        std::fs::metadata(archive.join("integrity.journal")).map_or(0, |meta| meta.len())
    };
    let seals = sealed(archive);
    traced.publish(20);
    until(&mut daemon, &log_path, "a seal of the second batch", || {
        sealed(archive) > seals
    });
    // What the mirror still holds of it is sealed in the intervals that
    // follow; then the third batch and the kill.
    std::thread::sleep(Duration::from_millis(1_000));
    let produced = bytes_under(&evidence);

    // `[start, end)` of each line of `shown` that begins with `prefix`
    // and holds `mark`.
    let ranges = |shown: &str, prefix: &str, mark: &str| -> Vec<(u64, u64)> {
        shown
            .lines()
            .filter(|line| line.starts_with(prefix) && line.contains(mark))
            .map(|line| {
                let inside = line
                    .split_once('[')
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .map(|(inside, _)| inside)
                    .unwrap_or_else(|| panic!("{line}"));
                let (start, end) = inside.split_once(", ").unwrap_or_else(|| panic!("{line}"));
                (start.parse().unwrap(), end.parse().unwrap())
            })
            .collect()
    };
    let time = format!("time recording {recording} [");
    let integrity = format!("recording {recording} [");

    // The kill must leave a tail of the trace recording unsealed, and when it
    // does is up to the host (karyos#1552): the batch may not be recorded
    // yet, or an interval may have sealed it already. So the daemon is killed
    // frozen, once its files show such a tail; until then it goes on, with
    // one more batch.
    let start = Instant::now();
    loop {
        traced.publish(20);
        std::thread::sleep(Duration::from_millis(20));
        daemon.freeze();
        let frozen = run.verify();
        if !ranges(&frozen, &integrity, " unsealed").is_empty() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no unsealed tail to kill at:\n{frozen}"
        );
        // Sealed to its end, and not a report that failed or found damage.
        assert!(
            !ranges(&frozen, &integrity, " seal=").is_empty(),
            "{frozen}"
        );
        // Without a trust file a sound sealed range is reported with exactly
        // these two reasons; damage adds or replaces them.
        assert_eq!(
            ranges(
                &frozen,
                &integrity,
                " reasons=untrusted_evidence,missing_evidence first_inconsistent="
            ),
            ranges(&frozen, &integrity, ""),
            "{frozen}"
        );
        daemon.resume();
    }
    daemon.0.kill().unwrap();
    let _ = daemon.0.wait().unwrap();
    drop(traced);
    // No entry was produced for the second batch or the third.
    assert_eq!(bytes_under(&evidence), produced);

    let killed = run.verify();
    // The first batch: entries of the declared clock, from the
    // recording's first byte.
    let entries = ranges(&killed, &time, " clock 5:");
    assert!(!entries.is_empty(), "{killed}");
    assert_eq!(entries[0].0, 0, "{killed}");
    let covered = entries.iter().map(|(_, end)| *end).max().unwrap_or(0);
    // The second: sealed, without entries, from where the entries end.
    let uncovered = ranges(&killed, &time, " uncovered no_evidence");
    assert_eq!(uncovered.len(), 1, "{killed}");
    assert_eq!(uncovered[0].0, covered, "{killed}");
    let sealed_end = ranges(&killed, &integrity, " seal=")
        .iter()
        .map(|(_, end)| *end)
        .max()
        .unwrap_or(0);
    assert_eq!(uncovered[0].1, sealed_end, "{killed}");
    // The third: recorded past the last seal, and unsealed.
    let unsealed = ranges(&killed, &integrity, " unsealed");
    assert_eq!(unsealed.len(), 1, "{killed}");
    assert_eq!(unsealed[0].0, sealed_end, "{killed}");

    // The next start, on a driver directory of its own.
    let second = dir("evidence-after-a-kill-second");
    let second_log = run.root.join("second.log");
    let mut daemon = run.start(&second, &second_log);
    until(&mut daemon, &second_log, "the start line", || {
        log(&second_log).contains("karyosd started")
    });
    // The first cycle logs what the start sealed.
    until(&mut daemon, &second_log, "the recovery seals", || {
        log(&second_log).contains(SEALED_AT_RECOVERY)
    });
    assert!(daemon.stop().success(), "{}", log(&second_log));

    let restarted = run.verify();
    // The entries are the same, and nothing was produced for the earlier
    // run's recording.
    assert_eq!(
        ranges(&restarted, &time, " clock 5:"),
        entries,
        "{restarted}"
    );
    // Every byte past them is under a seal, none `unsealed`, and is
    // reported uncovered to the recording's end.
    assert!(
        ranges(&restarted, &integrity, " unsealed").is_empty(),
        "{restarted}"
    );
    let end = ranges(&restarted, &integrity, " seal=")
        .iter()
        .map(|(_, end)| *end)
        .max()
        .unwrap_or(0);
    assert_eq!(end, unsealed[0].1, "{restarted}");
    assert_eq!(
        ranges(&restarted, &time, " uncovered no_evidence"),
        [(covered, end)],
        "{restarted}"
    );
    let _ = std::fs::remove_dir_all(&second);
    run.remove();
}

/// What the calibration journal holds when a `karyosd` of
/// [`karyosd_warns_at_its_start_of_a_trace_clock_without_a_recent_calibration`]
/// starts.
enum StartJournal {
    /// Never made.
    Absent,
    /// One calibration of the trace clock, 300 ms before the start.
    Calibrated,
    /// A committed position file of the wrong length, which no read of
    /// the journal decodes.
    Damaged,
}

/// karyos#1390: `karyosd` warns once, in its first cycle, when its start
/// found no calibration of the declared trace clock newer than the
/// calibration wait in the calibration journal: none at all, one whose
/// validity began longer ago, or a journal that could not be read, which
/// proves nothing either and whose error the line names. With one that
/// recent it writes no such line.
#[test]
fn karyosd_warns_at_its_start_of_a_trace_clock_without_a_recent_calibration() {
    use karyos_archive::integrity::calibration_journal::DURABLE_FILE;

    if no_time_identity() {
        return;
    }
    // (the calibration wait, the journal before the start, what the
    // line says of the newest calibration)
    let starts = [
        ("30s", StartJournal::Absent, Some("newest_calibration=none")),
        ("30s", StartJournal::Calibrated, None),
        ("100ms", StartJournal::Calibrated, Some(" ms ago")),
        (
            "30s",
            StartJournal::Damaged,
            Some("newest_calibration=the journal could not be read: Damaged("),
        ),
    ];
    for (index, (wait, journal, newest)) in starts.into_iter().enumerate() {
        let run = TraceClocked::new(
            &format!("stale-feed-{index}"),
            &["--archive-calibration-wait", wait],
        );
        match journal {
            StartJournal::Absent => {}
            StartJournal::Calibrated => {
                let _ = calibrate_monotonic(&run.journal, 5_000);
                // Past the short wait, well within the long one.
                std::thread::sleep(Duration::from_millis(300));
            }
            StartJournal::Damaged => {
                std::fs::create_dir_all(&run.journal).unwrap();
                std::fs::write(run.journal.join(DURABLE_FILE), [0_u8; 3]).unwrap();
            }
        }
        let log_path = run.root.join("daemon.log");
        let mut daemon = run.start(&run.dir, &log_path);
        until(&mut daemon, &log_path, "the start line", || {
            log(&log_path).contains("karyosd started")
        });
        assert_eq!(
            probe(&run.dir),
            ("ready".to_owned(), Some(0)),
            "{}",
            log(&log_path)
        );
        if newest.is_some() {
            until(&mut daemon, &log_path, "the line of the stale feed", || {
                log(&log_path).contains(STALE_FEED)
            });
        }
        assert!(daemon.stop().success(), "{}", log(&log_path));
        let text = log(&log_path);
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(STALE_FEED))
            .collect();
        match newest {
            Some(newest) => {
                assert_eq!(lines.len(), 1, "{index}:\n{text}");
                for field in ["WARN", "clock_domain=5 ", newest] {
                    assert!(lines[0].contains(field), "{index}: {field}: {}", lines[0]);
                }
                let wait_ms = if wait == "30s" { 30_000 } else { 100 };
                assert!(
                    lines[0].contains(&format!("calibration_wait_ms={wait_ms} ")),
                    "{index}: {}",
                    lines[0]
                );
            }
            None => assert!(lines.is_empty(), "{index}:\n{text}"),
        }
        run.remove();
    }
}

/// ADR-0117 point 5, end to end: a real ring overwrite. karyosd's trace
/// mirror holds two records while the driver drains a traced client's
/// burst into it, so the ring overwrites records before the publisher
/// reads them; the publisher reports them as losses of the client's own
/// journal, and `karyos-catalog verify --time-requirement` reports each
/// affected sealed range `no_evidence` with the lost journal and
/// sequences, and the recording's verdict `no_evidence` for capture,
/// never `met`.
#[test]
fn a_ring_overwrite_reaches_verify_as_no_evidence() {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::anchor::LedgerAnchorStore;

    if no_time_identity() {
        return;
    }
    let dir = dir("ring-overwrite");
    let root = dir.with_extension("root");
    let _ = std::fs::remove_dir_all(&root);
    let archive = root.join("archive");
    let journal = root.join("calibrations");
    let time_anchors = root.join("time-anchors");
    for path in [&archive, &time_anchors] {
        std::fs::create_dir_all(path).unwrap();
    }
    // The entries' anchor store must be there for verify to read it.
    drop(LedgerAnchorStore::open(StdDisk, &time_anchors, OPERATOR).unwrap());
    let record = format!("{STREAM}:{SESSION}");
    let log_path = root.join("daemon.log");
    let granularity = trace_granularity_ns();
    let trace_clock = format!("5:boot:{granularity}");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--record",
            &record,
            "--archive-time-evidence",
            "--archive-calibration-journal",
            journal.to_str().unwrap(),
            "--archive-trace-record",
            "50:1",
            "--archive-trace-clock",
            &trace_clock,
            "--archive-calibration-wait",
            "0s",
            "--archive-seal-interval",
            "200ms",
            "--trace-mirror-records",
            "2",
        ],
        &log_path,
    );
    let mut traced = Traced::new(&dir);
    traced.connected();
    // Bursts the driver drains many records of at once into two slots.
    for _ in 0..20 {
        traced.publish(50);
    }
    std::thread::sleep(Duration::from_millis(500));
    drop(traced);
    assert!(daemon.stop().success(), "{}", log(&log_path));
    let text = log(&log_path);
    let losses: u64 = text
        .lines()
        .find(|line| line.contains("trace mirror published"))
        .and_then(|line| line.split("losses=").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("{text}"));
    assert!(losses > 0, "no overwrite: {text}");

    let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
        .arg("verify")
        .arg(&archive)
        .arg("--time-requirement")
        .arg(format!("1000000000:{granularity}"))
        .arg("--time-anchors")
        .arg(format!("{}={}", hex(&OPERATOR), time_anchors.display()))
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    let lines: Vec<&str> = shown
        .lines()
        .filter(|line| line.contains(" loss journal "))
        .collect();
    assert!(
        !lines.is_empty(),
        "{shown}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for line in &lines {
        assert!(line.ends_with(" no_evidence"), "{line}");
        // Each overwrite's journal is known: the client's, never 0.
        assert!(!line.contains(" loss journal 0 "), "{line}");
    }
    assert!(
        shown.contains("time verdict: no_evidence (capture incomplete: "),
        "{shown}"
    );
    assert!(!shown.contains(" met\n"), "{shown}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs `karyos-tools probe --dir <dir> --timeout 1000`, as an
/// orchestrator's exec probe does (R-CORE-35): its line and exit status.
/// A probe's outcome: its line and exit status, which compare with a
/// `(line, status)` pair, and its standard error, which a failed
/// comparison prints with them, beside the daemon's log the assertions
/// print (karyos#1388).
struct Probed {
    line: String,
    status: Option<i32>,
    stderr: String,
}

impl PartialEq<(String, Option<i32>)> for Probed {
    fn eq(&self, (line, status): &(String, Option<i32>)) -> bool {
        self.line == *line && self.status == *status
    }
}

impl std::fmt::Debug for Probed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "({:?}, {:?}), the probe's standard error: {:?}",
            self.line, self.status, self.stderr
        )
    }
}

fn probe(dir: &Path) -> Probed {
    let output = Command::new(env!("CARGO_BIN_EXE_karyos-tools"))
        .args(["probe", "--dir"])
        .arg(dir)
        .args(["--timeout", "1000"])
        .output()
        .unwrap();
    Probed {
        line: String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_owned(),
        status: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Waits until `seen` holds: for as long as `daemon` runs, and at most
/// 60 s, a bound that only ends a run that is stuck.
fn until(daemon: &mut Daemon, log_path: &Path, what: &str, mut seen: impl FnMut() -> bool) {
    let start = Instant::now();
    while !seen() {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "karyosd exited before {what}:\n{}",
            log(log_path)
        );
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no {what}:\n{}",
            log(log_path)
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Whether `error` says that no driver listens yet: its socket is absent,
/// or refuses the connection because it is bound and not listening
/// (karyos#1719).
fn not_listening_yet(error: &SysError) -> bool {
    let SysError::Os { errno, .. } = error else {
        return false;
    };
    matches!(
        std::io::Error::from_raw_os_error(*errno).kind(),
        ErrorKind::NotFound | ErrorKind::ConnectionRefused
    )
}

/// Whether the driver of `dir` accepts a connection, which the file of its
/// socket does not tell: the file is there from the bind, before the
/// listen (karyos#1719). The connection is closed at once and sends
/// nothing. An error that waiting does not mend fails the test.
fn accepts(dir: &Path) -> bool {
    match karyos_sys::ipc::connect(dir, Duration::from_secs(1)) {
        Ok(_) => true,
        Err(error) if not_listening_yet(&error) => false,
        Err(error) => panic!("the admission socket in {}: {error}", dir.display()),
    }
}

/// Connects to the driver of `dir`, says `Hello` as a client does and waits
/// for what comes back: `Ok` when the driver closed the connection without
/// an answer, else what came instead.
///
/// Until the driver listens the connect is tried again, never at `cutoff` or
/// later. It speaks over the socket itself, as `Client::connect` reports a
/// closed connection and a malformed answer as the same error.
fn closed_unanswered(dir: &Path, cutoff: Instant) -> Result<(), String> {
    use karyos_protocol::admission::{MAX_MESSAGE_LENGTH, Message, VERSION};
    use karyos_sys::ipc::{self, PidFd, Recv, Sent};

    let mut last = None;
    let socket = loop {
        if Instant::now() >= cutoff {
            return Err(format!(
                "it never reached karyosd during its start; last seen: {last:?}"
            ));
        }
        // The timeout is also that of the receive below: far longer than
        // the test lasts.
        match ipc::connect(dir, Duration::from_secs(120)) {
            Ok(socket) => break socket,
            Err(error) if not_listening_yet(&error) => last = Some(error),
            Err(error) => return Err(format!("connect: {error}")),
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let pidfd = PidFd::of_self().map_err(|error| format!("pidfd: {error}"))?;
    let mut buffer = [0u8; MAX_MESSAGE_LENGTH];
    let length = Message::Hello { version: VERSION }
        .encode(&mut buffer)
        .map_err(|error| format!("encode: {error:?}"))?;
    match ipc::send(socket.as_fd(), &buffer[..length], Some(pidfd.as_fd())) {
        Ok(Sent::Sent) => {}
        other => return Err(format!("send: {other:?}")),
    }
    match ipc::recv(socket.as_fd(), &mut buffer) {
        Ok(Recv::PeerClosed) => Ok(()),
        Ok(Recv::Message(received)) => Err(format!(
            "karyosd answered: {:?}",
            Message::decode(&buffer[..received.len])
        )),
        other => Err(format!("receive: {other:?}")),
    }
}

/// What `karyosd` logs when the sealing of a recording stops while it
/// runs (karyos#1380).
const SEALING_STOPPED: &str = "archive sealing stopped for these recordings";

/// What it logs, once, when its Archive's start found stopped recordings
/// unsealed past a loss they recorded (karyos#1380).
const UNSEALED: &str =
    "archive recordings are unsealed from where a loss they recorded stopped their sealing";

/// Asks over the control streams for an async recording of the daemon's
/// stream, as no tool of the repository does; returns its id.
fn start_async_recording(client: &mut Client<karyos_client::ipc::RemoteClient>) -> u64 {
    use karyos_archive::recorder::{Mode, OnLap};
    use karyos_archive::segment::SyncPolicy;

    const CORRELATION: u64 = (0xC3 << 32) | 1;
    let mut requests = Requests(
        client
            .add_concurrent_publication("karyos:ipc", StreamId::new(REQUESTS))
            .unwrap(),
    );
    let mut responses = Responses(
        client
            .add_subscription("karyos:ipc", StreamId::new(RESPONSES))
            .unwrap(),
    );
    let mut out = vec![0u8; MAX_REQUEST];
    let length = ControlMessage::StartRecording(karyos_archive::control::StartRecording {
        correlation_id: CORRELATION,
        stream_id: STREAM,
        session_id: SESSION,
        mode: Mode::Async {
            on_lap: OnLap::Resume,
        },
        sync_policy: SyncPolicy::Every {
            interval_ns: 1_000_000,
        },
        segment_length: 0,
        channel: "karyos:ipc",
    })
    .encode(&mut out)
    .unwrap();
    let start = Instant::now();
    while !requests.send(&out[..length]) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "request not sent"
        );
        let _ = client.poll();
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut answer = vec![0u8; MAX_ANSWER];
    loop {
        assert!(start.elapsed() < Duration::from_secs(10), "no start answer");
        let _ = client.poll();
        if let Some(read) = responses.next(&mut answer)
            && let Ok(ControlMessage::ControlResponse(response)) =
                ControlMessage::decode(&answer[..read])
            && response.correlation_id == CORRELATION
        {
            assert_eq!(response.code, ResponseCode::Ok, "{}", response.message);
            return response.id;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The lines of `logged` that hold `what`.
fn lines_with<'a>(logged: &'a str, what: &str) -> Vec<&'a str> {
    logged.lines().filter(|line| line.contains(what)).collect()
}

/// The text of `line` between `from` and the next `to` after it.
fn between<'a>(line: &'a str, from: &str, to: &str) -> &'a str {
    let rest = line.split_once(from).map_or("", |(_, rest)| rest);
    rest.split_once(to).map_or(rest, |(found, _)| found)
}

/// karyos#1380: `karyosd` writes one warning when the sealing of a
/// recording stops at a loss the recording recorded, naming the
/// recording, the range left unsealed and the loss; and one warning at
/// every later start, naming the same recording, the same start of its
/// unsealed range and a loss that starts where that one did: a loss the
/// recording records next to it joins it in the store, so a later line
/// can name a longer loss than the line written when the sealing
/// stopped. The recording is one a client asks
/// for over the control streams in the async mode, the only kind that
/// records a loss: its reader does not hold the publisher back, and a
/// publisher that writes faster than the Archive reads laps it. While
/// the recording has lost nothing no such line is written.
/// `karyos-catalog verify` reports the same range unsealed, with the
/// loss as its reason.
#[test]
fn karyosd_logs_a_recording_whose_sealing_stopped_at_a_recorded_loss() {
    const STARTED: &str = "karyosd started";

    let dir = dir("sealing-stopped");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let extra = ["--archive-seal-interval", "10ms"];
    let log_path = dir.with_extension("first.log");
    let mut daemon = Daemon::start(&dir, &archive, &extra, &log_path);
    let mut client = connect(&dir);
    let recording = start_async_recording(&mut client);
    let mut publication = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(STREAM))
        .unwrap();
    // A few messages at the Archive's pace: recorded and sealed, and
    // nothing is logged.
    let message = [7u8; 1024];
    let (mut sent, start) = (0u32, Instant::now());
    while sent < 4 {
        assert!(start.elapsed() < Duration::from_secs(10), "sent {sent}");
        let _ = client.poll();
        match publication.offer(&message) {
            Ok(_) => sent += 1,
            Err(OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction) => {
            }
            Err(error) => panic!("offer: {error}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        lines_with(&log(&log_path), SEALING_STOPPED).is_empty(),
        "{}",
        log(&log_path)
    );
    // Bursts of several terms, faster than the Archive reads, until it
    // has recorded a loss and its sealing has stopped there.
    until(&mut daemon, &log_path, "the stopped sealing's line", || {
        for _ in 0..512 {
            let _ = publication.offer(&message);
        }
        let _ = client.poll();
        log(&log_path).contains(SEALING_STOPPED)
    });
    // The line is written once for the recording, whatever it loses next.
    for _ in 0..20 {
        for _ in 0..512 {
            let _ = publication.offer(&message);
        }
        let _ = client.poll();
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(publication);
    drop(client);
    assert!(daemon.stop().success(), "{}", log(&log_path));
    let logged = log(&log_path);
    let lines = lines_with(&logged, SEALING_STOPPED);
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains("recordings=1 "), "{}", lines[0]);
    let named = format!("listed=recording {recording} [");
    assert!(lines[0].contains(&named), "{}", lines[0]);
    // Where its seals end, and where the loss starts: the same at every
    // later start. Where the loss ends is not: the recording went on
    // losing, and a loss that adjoins this one is one loss with it.
    let sealed = between(lines[0], &named, ",").to_owned();
    let loss = between(lines[0], ") unsealed: it recorded the loss of [", ",").to_owned();
    assert!(sealed.parse::<u64>().is_ok(), "{}", lines[0]);
    assert!(loss.parse::<u64>().is_ok(), "{}", lines[0]);
    assert!(lines_with(&logged, UNSEALED).is_empty(), "{logged}");
    let _ = std::fs::remove_file(&log_path);

    let verify = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
        .arg("verify")
        .arg(&archive)
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&verify.stdout).into_owned();
    let unsealed = format!("recording {recording} [{sealed}, ");
    let stated = format!(") unsealed unverifiable: the recording recorded the loss of [{loss}, ");
    assert!(
        report.lines().any(|line| line.starts_with(&unsealed)
            && line.contains(&stated)
            && line.ends_with(
                "), and its sealing stopped at its last seal before that loss: no seal is \
                 made of a range that holds one"
            )),
        "{unsealed}..{stated}:\n{report}{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    for run in ["second", "third"] {
        let log_path = dir.with_extension(format!("{run}.log"));
        let mut daemon = Daemon::start(&dir, &archive, &extra, &log_path);
        until(&mut daemon, &log_path, "the start line", || {
            log(&log_path).contains(STARTED)
        });
        assert_eq!(
            probe(&dir),
            ("ready".to_owned(), Some(0)),
            "{run}:\n{}",
            log(&log_path)
        );
        assert!(daemon.stop().success(), "{run}:\n{}", log(&log_path));
        let logged = log(&log_path);
        let lines = lines_with(&logged, UNSEALED);
        assert_eq!(lines.len(), 1, "{run}:\n{logged}");
        assert!(lines[0].contains("WARN"), "{run}: {}", lines[0]);
        assert!(lines[0].contains("recordings=1 "), "{run}: {}", lines[0]);
        assert!(
            lines[0].contains(&format!("{named}{sealed}, ")),
            "{run}: {sealed}: {}",
            lines[0]
        );
        assert!(
            lines[0].contains(&format!(") unsealed: it recorded the loss of [{loss}, ")),
            "{run}: {loss}: {}",
            lines[0]
        );
        assert!(
            lines_with(&logged, SEALING_STOPPED).is_empty(),
            "{run}:\n{logged}"
        );
        let _ = std::fs::remove_file(&log_path);
    }
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What `karyosd` logs, once, when its Archive's start sealed the tails
/// of recordings an earlier run left open (karyos#1391).
const SEALED_AT_RECOVERY: &str = "archive start sealed the tails of recordings";

/// A recording a crash left open in `archive`, after those it holds: four
/// writes of 4096 in two segments of 8192, the first of them sealed and
/// the rest not, as a run that died after its last interval leaves it.
fn crashed_unsealed(archive: &Path) -> u64 {
    use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::journal::IntegrityJournal;
    use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

    std::fs::create_dir_all(archive).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, archive).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: STREAM,
            session_id: SESSION,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [1, 2],
                    registration: 3,
                    incarnation: 1,
                },
            },
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, archive, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, archive).unwrap().journal;
    for index in 0..4u8 {
        let bytes = vec![index + 1; 4096];
        let at = u64::from(index) * 4096;
        store.append(at, &bytes).unwrap();
        if index == 0 {
            journal.seal_segment(id, at, &bytes, false).unwrap();
        }
    }
    store.sync().unwrap();
    id
}

/// karyos#1391: the start of `karyosd` seals the tail of a recording a
/// crash left open, and writes one warning for it with the count of the
/// recordings, of the seal records and of the bytes; it starts, answers
/// a probe and stops cleanly. `karyos-catalog verify` then reports the
/// tail under its seals, one range in each segment, marked
/// `sealed_at_recovery`, where it reported it `unsealed` before. The next start seals nothing and writes no such
/// line.
#[test]
fn karyosd_seals_at_its_start_the_tail_a_crash_left_unsealed() {
    const STARTED: &str = "karyosd started";

    let verify = |archive: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
            .arg("verify")
            .arg(archive)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let dir = dir("sealed-at-recovery");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    for expected in 1..=2 {
        assert_eq!(crashed_unsealed(&archive), expected);
    }
    let before = verify(&archive);
    for recording in 1..=2 {
        assert!(
            before.contains(&format!(
                "recording {recording} [4096, 16384) unsealed unverifiable"
            )),
            "{before}"
        );
    }
    for (run, sealed) in [("first", true), ("second", false)] {
        let log_path = dir.with_extension(format!("{run}.log"));
        let mut daemon = Daemon::start(&dir, &archive, &[], &log_path);
        until(&mut daemon, &log_path, "the start line", || {
            log(&log_path).contains(STARTED)
        });
        assert_eq!(
            probe(&dir),
            ("ready".to_owned(), Some(0)),
            "{run}:\n{}",
            log(&log_path)
        );
        assert!(daemon.stop().success(), "{run}:\n{}", log(&log_path));
        let logged = log(&log_path);
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains(SEALED_AT_RECOVERY))
            .collect();
        if sealed {
            assert_eq!(lines.len(), 1, "{run}:\n{logged}");
            assert!(lines[0].contains("WARN"), "{run}: {}", lines[0]);
            for field in [
                "recordings=2 ",
                "seals=4 ",
                "bytes=24576 ",
                "unread=0 ",
                "left_recordings=0 ",
                "left_bytes=0",
            ] {
                assert!(lines[0].contains(field), "{run}: {field}: {}", lines[0]);
            }
        } else {
            assert!(lines.is_empty(), "{run}:\n{logged}");
        }
        let after = verify(&archive);
        for recording in 1..=2 {
            for range in ["[4096, 8192)", "[8192, 16384)"] {
                let range = format!("recording {recording} {range} ");
                let line = after
                    .lines()
                    .find(|line| line.starts_with(&range))
                    .unwrap_or_else(|| panic!("{run}: {range}:\n{after}"));
                assert!(line.contains(" sealed_at_recovery "), "{run}: {line}");
                assert!(!line.contains("unsealed"), "{run}: {line}");
            }
        }
        assert_eq!(
            after.matches("sealed_at_recovery").count(),
            4,
            "{run}:\n{after}"
        );
        let _ = std::fs::remove_file(&log_path);
    }
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Asks for the stop of `recording` over the control streams, as
/// [`replay`] asks for a replay, and waits for the answer `Ok`.
fn stop_recording(client: &mut Client<karyos_client::ipc::RemoteClient>, recording: u64) {
    const CORRELATION: u64 = (0xC3 << 32) | 1;
    let mut requests = Requests(
        client
            .add_concurrent_publication("karyos:ipc", StreamId::new(REQUESTS))
            .unwrap(),
    );
    let mut responses = Responses(
        client
            .add_subscription("karyos:ipc", StreamId::new(RESPONSES))
            .unwrap(),
    );
    let mut out = vec![0u8; MAX_REQUEST];
    let length = ControlMessage::StopRecording(karyos_archive::control::StopRecording {
        correlation_id: CORRELATION,
        recording_id: recording,
    })
    .encode(&mut out)
    .unwrap();
    let start = Instant::now();
    while !requests.send(&out[..length]) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "request not sent"
        );
        let _ = client.poll();
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut answer = vec![0u8; MAX_ANSWER];
    loop {
        assert!(start.elapsed() < Duration::from_secs(10), "no stop answer");
        let _ = client.poll();
        if let Some(read) = responses.next(&mut answer)
            && let Ok(ControlMessage::ControlResponse(response)) =
                ControlMessage::decode(&answer[..read])
            && response.correlation_id == CORRELATION
        {
            assert_eq!(response.code, ResponseCode::Ok, "{}", response.message);
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What `karyosd` logs, once per recording, when the first of its trace
/// records states an uncertainty past the declared granularity
/// (karyos#1377).
const PAST_FIRST: &str = "trace record past the declared granularity";

/// And with the recording's totals of such records, once, at its stop:
/// the daemon's own, or one asked for over the control streams.
const PAST_TOTALS: &str = "trace records past the declared granularity, totals";

/// What `karyosd` logs, once, when its Archive's start chained catalog
/// records that its integrity journal did not hold (karyos#1365).
const CHAINED: &str = "archive start chained catalog records";

/// A catalog in the directory `archive`, which exists, with a recording
/// of each of `streams`, the first `stopped` of them stopped empty, and
/// no integrity journal: what a run that died between each catalog record
/// and its chain record leaves (karyos#1365).
fn unchained_catalog(archive: &Path, streams: &[i32], stopped: u64) {
    use karyos_archive::catalog::{
        Catalog, NewRecording, SourceIncarnation, StopReason, StreamFormat,
    };
    use karyos_archive::disk::StdDisk;
    use karyos_archive::segment::{Geometry, SyncPolicy};

    let mut catalog = Catalog::open(StdDisk, archive).unwrap().catalog;
    for stream_id in streams.iter().copied() {
        catalog
            .start(NewRecording {
                stream_id,
                session_id: SESSION,
                channel: b"karyos:ipc",
                start: 0,
                start_time_ns: 0,
                geometry: Geometry::new(64 * 1024, 1024 * 1024).unwrap(),
                policy: SyncPolicy::PerSegment,
                format: StreamFormat {
                    lane: karyos_sys::frame::Lane::ZERO,
                    initial_term_id: 0,
                    mtu: core::num::NonZeroU32::new(1408).unwrap(),
                    source: SourceIncarnation {
                        driver: [1, 2],
                        registration: 3,
                        incarnation: 1,
                    },
                },
                required: false,
            })
            .unwrap();
    }
    for id in 1..=stopped {
        catalog.stop(id, 0, 0, StopReason::Empty, false).unwrap();
    }
}

/// What `karyosd` logs when its Archive's start found sealed ranges
/// missing from the directory (karyos#1376).
const MISSING: &str = "archive recordings have sealed bytes their directory no longer holds";

/// A recording a crash left open in `archive`, after those it holds:
/// four writes of 4096, each sealed by the next four seal records, in
/// two segments of 8192.
fn crashed_sealed(archive: &Path) -> u64 {
    use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::journal::IntegrityJournal;
    use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

    std::fs::create_dir_all(archive).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, archive).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: STREAM,
            session_id: SESSION,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [1, 2],
                    registration: 3,
                    incarnation: 1,
                },
            },
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, archive, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, archive).unwrap().journal;
    for index in 0..4u8 {
        let bytes = vec![index + 1; 4096];
        let at = u64::from(index) * 4096;
        store.append(at, &bytes).unwrap();
        journal.seal_segment(id, at, &bytes, false).unwrap();
    }
    store.sync().unwrap();
    id
}

/// karyos#1376: `karyosd` writes one error line for the sealed ranges its
/// Archive's start found missing from the directory, with their count,
/// the count of their recordings and the first ranges named (recording,
/// range, first seal record), at every start and not only at the one that
/// settles the recording; it starts, answers a probe and stops cleanly
/// all the same. Whichever segment went: all of them (the recording is
/// stopped empty), the last (the Archive's shortened index, which
/// `karyosd` did not log either), or the first, which the recording's end
/// does not show. A recording held whole logs nothing. Ten recordings
/// with every file gone are one line still, naming eight.
#[test]
fn karyosd_logs_the_sealed_ranges_its_archive_no_longer_holds() {
    const STARTED: &str = "karyosd started";

    /// A case: its name, its recordings, the segments removed from each,
    /// and what the line holds; `None` for no line.
    type Case = (
        &'static str,
        u64,
        &'static [u64],
        Option<&'static [&'static str]>,
    );
    let cases: [Case; 5] = [
        (
            "all",
            1,
            &[0, 8192],
            Some(&[
                "ranges=1 ",
                "recordings=1 ",
                "listed=recording 1 [0, 16384) seal record 0",
            ]),
        ),
        (
            "last",
            1,
            &[8192],
            Some(&[
                "ranges=1 ",
                "recordings=1 ",
                "listed=recording 1 [8192, 16384) seal record 2",
            ]),
        ),
        (
            "first",
            1,
            &[0],
            Some(&[
                "ranges=1 ",
                "recordings=1 ",
                "listed=recording 1 [0, 8192) seal record 0",
            ]),
        ),
        ("none", 1, &[], None),
        (
            "many",
            10,
            &[0, 8192],
            Some(&[
                "ranges=10 ",
                "recordings=10 ",
                "listed=recording 1 [0, 16384) seal record 0; recording 2 [0, 16384) seal record 4; ",
                "; recording 8 [0, 16384) seal record 28",
            ]),
        ),
    ];
    for (name, recordings, removed, fields) in cases {
        let dir = dir(&format!("missing-{name}"));
        let archive = dir.with_extension("archive");
        let _ = std::fs::remove_dir_all(&archive);
        for expected in 1..=recordings {
            let id = crashed_sealed(&archive);
            assert_eq!(id, expected);
            for base in removed {
                for extension in ["seg", "idx"] {
                    std::fs::remove_file(
                        archive.join(format!("{id:016x}-{base:016x}.{extension}")),
                    )
                    .unwrap();
                }
            }
        }
        for run in ["first", "second"] {
            let log_path = dir.with_extension(format!("{run}.log"));
            let mut daemon = Daemon::start(&dir, &archive, &[], &log_path);
            until(&mut daemon, &log_path, "the start line", || {
                log(&log_path).contains(STARTED)
            });
            assert_eq!(
                probe(&dir),
                ("ready".to_owned(), Some(0)),
                "{name} {run}:\n{}",
                log(&log_path)
            );
            assert!(daemon.stop().success(), "{name} {run}:\n{}", log(&log_path));
            let logged = log(&log_path);
            let lines: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains(MISSING))
                .collect();
            match fields {
                Some(fields) => {
                    assert_eq!(lines.len(), 1, "{name} {run}:\n{logged}");
                    assert!(lines[0].contains("ERROR"), "{name} {run}: {}", lines[0]);
                    for field in fields {
                        assert!(
                            lines[0].contains(field),
                            "{name} {run}: {field}: {}",
                            lines[0]
                        );
                    }
                    assert!(!lines[0].contains("recording 9 ["), "{name}: {}", lines[0]);
                }
                None => assert!(lines.is_empty(), "{name} {run}:\n{logged}"),
            }
            let _ = std::fs::remove_file(&log_path);
        }
        let _ = std::fs::remove_dir_all(&archive);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What `karyosd` logs when its Archive's start left recordings it could
/// not settle or reconcile (karyos#1384, karyos#1389).
const UNRECOVERED: &str = "archive recordings the start could not settle or reconcile";

/// karyos#1384 (it refused to start at karyos#1376): a recording a crash
/// left open whose floor record names a segment that is gone. The Archive
/// recovers an open recording through its store, and this store refuses
/// (`SegmentError::FloorMissing`). `karyosd` starts all the same, at every
/// start: it is ready, writes one error line naming the recording with
/// the store's error, and no line of missing sealed ranges, since the
/// recording is not stopped. It lists the recording as recording, with
/// nothing written past its start, beside the recording it makes at boot
/// of the same stream. The floor record and the files are left as they
/// are.
///
/// The operator's way out by giving the recording up: its files moved
/// aside whole, out of the archive directory. The next start finds no
/// segment of it, stops it empty and reports everything it sealed as
/// missing, as for any recording whose files are gone, and names nothing
/// it could not settle. The Archive's purge never gives an open recording
/// a floor, so the state is made by hand.
#[test]
fn karyosd_starts_past_an_open_recording_whose_floor_segment_is_gone() {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::segment::{Geometry, SegmentError, SegmentStore, SyncPolicy};

    let dir = dir("floor-gone");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    let id = crashed_sealed(&archive);
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &archive, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(8192).unwrap(), 8192);
    drop(store);
    for extension in ["seg", "idx"] {
        std::fs::remove_file(archive.join(format!("{id:016x}-{:016x}.{extension}", 8192))).unwrap();
    }
    let floor = archive.join(format!("{id:016x}.floor"));
    assert!(floor.exists());
    let error = SegmentError::FloorMissing { floor: 8192 }.to_string();

    let record = format!("{STREAM}:{SESSION}");
    starts_and_logs_unrecovered(
        &dir,
        &archive,
        &["--record", &record],
        &format!("listed=recording 1 settle: {error}"),
        |client| {
            let listing = list(client);
            let open = listing
                .recordings
                .iter()
                .find(|recorded| recorded.recording_id == id)
                .unwrap();
            assert_eq!((open.stream_id, open.start), (STREAM, 0), "{listing:?}");
            assert!(
                matches!(open.state, RecordingState::Recording { written: 0, .. }),
                "{listing:?}"
            );
            assert!(
                listing
                    .recordings
                    .iter()
                    .any(|recorded| recorded.recording_id != id
                        && recorded.stream_id == STREAM
                        && matches!(recorded.state, RecordingState::Recording { .. })),
                "{listing:?}"
            );
        },
    );
    assert!(floor.exists());

    let aside = dir.with_extension("aside");
    let _ = std::fs::remove_dir_all(&aside);
    std::fs::create_dir_all(&aside).unwrap();
    let prefix = format!("{id:016x}");
    for entry in std::fs::read_dir(&archive).unwrap() {
        let name = entry.unwrap().file_name();
        if name.to_string_lossy().starts_with(&prefix) {
            std::fs::rename(archive.join(&name), aside.join(&name)).unwrap();
        }
    }
    starts_and_logs_missing(
        &dir,
        &archive,
        "listed=recording 1 [0, 16384) seal record 0",
    );
    assert!(aside.join(format!("{id:016x}.floor")).exists());
    let _ = std::fs::remove_dir_all(&aside);
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1384 (it refused to start at karyos#1376): a recording a crash
/// left open that has lost one file of a segment's two, here the index of
/// its first segment (`BadHeader` with `Incomplete`). `karyosd` starts at
/// every start, writes the one error line naming it with the store's
/// error, and reports nothing missing; `karyos-catalog verify` names it on
/// standard error, reports none of its ranges and exits 2. The operator's
/// way out by
/// repairing it: the index put back, from a copy. The next start settles
/// the recording `Recovered` at its end and writes no line.
#[test]
fn karyosd_starts_past_an_open_recording_with_one_file_of_a_segment_gone() {
    use karyos_archive::catalog::StopReason;
    use karyos_archive::disk::StdDisk;
    use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

    let dir = dir("half-gone");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    let id = crashed_sealed(&archive);
    let index = archive.join(format!("{id:016x}-{:016x}.idx", 0));
    let copy = dir.with_extension("idx");
    std::fs::rename(&index, &copy).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let error = SegmentStore::recover(StdDisk, &archive, id, geometry, SyncPolicy::PerSegment)
        .unwrap_err()
        .to_string();
    starts_and_logs_unrecovered(
        &dir,
        &archive,
        &[],
        &format!("listed=recording 1 settle: {error}"),
        |_| {},
    );
    let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
        .arg("verify")
        .arg(&archive)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(err.contains(&format!("recording {id}: ")), "{err}");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(&format!("recording {id} [")),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    std::fs::rename(&copy, &index).unwrap();
    starts_and_logs_nothing(&dir, &archive, |client| {
        let listing = list(client);
        let settled = listing
            .recordings
            .iter()
            .find(|recorded| recorded.recording_id == id)
            .unwrap();
        assert!(
            matches!(&settled.state, RecordingState::Stopped(stop)
                if stop.position == 16384 && stop.reason == StopReason::Recovered),
            "{listing:?}"
        );
    });
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1384: a recording a crash left open whose last index the
/// process may not read (`EACCES`). `karyosd` starts, and its one error
/// line names the recording with the operating system's error; with the
/// permission given back, the next start settles it and writes no line.
/// A process that permissions do not bind (root in a container) cannot
/// be denied this way, and the test ends there.
#[test]
fn karyosd_starts_past_an_open_recording_it_may_not_read() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = dir("unreadable");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    let id = crashed_sealed(&archive);
    let index = archive.join(format!("{id:016x}-{:016x}.idx", 8192));
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&index).is_ok() {
        let _ = std::fs::remove_dir_all(&archive);
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    starts_and_logs_unrecovered(&dir, &archive, &[], "Permission denied", |_| {});
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o644)).unwrap();
    starts_and_logs_nothing(&dir, &archive, |_| {});
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Starts `karyosd` twice on `archive`, with `extra` arguments: each
/// start is ready, runs `check` with a client, stops cleanly and writes
/// one error line for the
/// recordings its start could not settle or reconcile, which holds
/// `listed` and counts one recording, and no line of missing sealed
/// ranges.
fn starts_and_logs_unrecovered(
    dir: &Path,
    archive: &Path,
    extra: &[&str],
    listed: &str,
    mut check: impl FnMut(&mut Client<karyos_client::ipc::RemoteClient>),
) {
    for run in ["first", "second"] {
        let logged = started(dir, archive, extra, run, &mut check);
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains(UNRECOVERED))
            .collect();
        assert_eq!(lines.len(), 1, "{run}:\n{logged}");
        assert!(lines[0].contains("ERROR"), "{run}: {}", lines[0]);
        assert!(lines[0].contains("recordings=1 "), "{run}: {}", lines[0]);
        assert!(lines[0].contains(listed), "{run}: {listed}: {}", lines[0]);
        assert!(!logged.contains(MISSING), "{run}:\n{logged}");
    }
}

/// Starts `karyosd` on `archive`: it is ready, runs `check` with a
/// client, stops cleanly, and writes no line of recordings it could not
/// settle and none of missing sealed ranges.
fn starts_and_logs_nothing(
    dir: &Path,
    archive: &Path,
    mut check: impl FnMut(&mut Client<karyos_client::ipc::RemoteClient>),
) {
    let logged = started(dir, archive, &[], "repaired", &mut check);
    assert!(!logged.contains(UNRECOVERED), "{logged}");
    assert!(!logged.contains(MISSING), "{logged}");
}

/// Starts `karyosd` on `archive` as `run`, with `extra` arguments, waits
/// for its start line and a
/// ready probe, runs `check` with a client, stops it cleanly and returns
/// its log.
fn started(
    dir: &Path,
    archive: &Path,
    extra: &[&str],
    run: &str,
    check: &mut impl FnMut(&mut Client<karyos_client::ipc::RemoteClient>),
) -> String {
    let log_path = dir.with_extension(format!("{run}.log"));
    let mut daemon = Daemon::start(dir, archive, extra, &log_path);
    until(&mut daemon, &log_path, "the start line", || {
        log(&log_path).contains("karyosd started")
    });
    assert_eq!(
        probe(dir),
        ("ready".to_owned(), Some(0)),
        "{run}:\n{}",
        log(&log_path)
    );
    let mut client = connect(dir);
    check(&mut client);
    drop(client);
    assert!(daemon.stop().success(), "{run}:\n{}", log(&log_path));
    let logged = log(&log_path);
    let _ = std::fs::remove_file(&log_path);
    logged
}

/// Starts `karyosd` twice on `archive`: each start is ready, stops
/// cleanly and writes one line for the missing sealed ranges, which
/// holds `listed`.
fn starts_and_logs_missing(dir: &Path, archive: &Path, listed: &str) {
    for run in ["third", "fourth"] {
        let log_path = dir.with_extension(format!("{run}.log"));
        let mut daemon = Daemon::start(dir, archive, &[], &log_path);
        until(&mut daemon, &log_path, "the start line", || {
            log(&log_path).contains("karyosd started")
        });
        assert_eq!(
            probe(dir),
            ("ready".to_owned(), Some(0)),
            "{run}:\n{}",
            log(&log_path)
        );
        assert!(daemon.stop().success(), "{run}:\n{}", log(&log_path));
        let logged = log(&log_path);
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains(MISSING))
            .collect();
        assert_eq!(lines.len(), 1, "{run}:\n{logged}");
        assert!(lines[0].contains(listed), "{run}: {}", lines[0]);
        assert!(!logged.contains(UNRECOVERED), "{run}:\n{logged}");
        let _ = std::fs::remove_file(&log_path);
    }
}

/// A `karyosd` whose start is held open for as long as a test needs, with
/// no timing: its trust file is a FIFO, the Archive's start reads it
/// before it opens its catalog, and that read ends when [`release`] has
/// written the file. It records [`STREAM`] at boot.
struct HeldStart {
    /// The driver's directory.
    dir: PathBuf,
    /// The directory of the Archive, the trust file and the log.
    root: PathBuf,
    /// The FIFO in place of the trust file.
    trust: PathBuf,
    log_path: PathBuf,
    daemon: Daemon,
    /// Taken right before `karyosd` was spawned, after the files above were
    /// written: its own clocks start later.
    spawned: Instant,
}

impl HeldStart {
    /// Starts `karyosd` with `extra` arguments and waits until its
    /// admission socket accepts a connection.
    fn new(name: &str, extra: &[&str]) -> Self {
        let mut held = Self::spawned(name, extra);
        until(
            &mut held.daemon,
            &held.log_path,
            "answer of the admission socket",
            || accepts(&held.dir),
        );
        held
    }

    /// The arguments of a start held on the trust file of `root`.
    fn args(root: &Path) -> Vec<String> {
        let public =
            hex(&karyos_archive::integrity::test_key::TestKey::from_seed(SIGNER_SEED).public());
        vec![
            "--record".to_owned(),
            format!("{STREAM}:{SESSION}"),
            "--archive-signer".to_owned(),
            root.join("signer.sh").to_str().unwrap().to_owned(),
            "--archive-signer-key".to_owned(),
            public,
            "--archive-trust".to_owned(),
            root.join("trust").to_str().unwrap().to_owned(),
        ]
    }

    /// Starts `karyosd` again on the directories of a held start, its log
    /// in `log`: the trust file is still the FIFO, so this start is held
    /// too until [`release`].
    fn again(dir: &Path, root: &Path, extra: &[&str], log: &Path) -> Daemon {
        let args = Self::args(root);
        let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
        args.extend_from_slice(extra);
        Daemon::start(dir, &root.join("archive"), &args, log)
    }

    /// Starts `karyosd` with `extra` arguments and waits for nothing.
    fn spawned(name: &str, extra: &[&str]) -> Self {
        let dir = dir(name);
        let root = dir.with_extension("root");
        let _ = std::fs::remove_dir_all(&root);
        let archive = root.join("archive");
        std::fs::create_dir_all(&archive).unwrap();
        register_signer(&archive);
        let trust = root.join("trust");
        assert!(
            Command::new("mkfifo")
                .arg(&trust)
                .status()
                .unwrap()
                .success()
        );
        let signer = root.join("signer.sh");
        std::fs::write(
            &signer,
            format!(
                "#!/bin/sh\n{SIGNER}=1 \"{}\" --exact signer_process --nocapture --test-threads=1 2>/dev/null | grep -E '^[0-9a-f]{{128}}$'\n",
                std::env::current_exe().unwrap().display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&signer, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let log_path = root.join("daemon.log");
        let args = Self::args(&root);
        let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
        args.extend_from_slice(extra);
        let spawned = Instant::now();
        let daemon = Daemon::start(&dir, &archive, &args, &log_path);
        Self {
            dir,
            root,
            trust,
            log_path,
            daemon,
            spawned,
        }
    }
}

/// Lets a held start go on: writes the trust file. Opening the FIFO to
/// write waits for karyosd's reader, so nothing is written to a FIFO
/// nobody reads.
fn release(trust: &Path, log_path: &Path) {
    let authority = karyos_archive::integrity::test_key::TestKey::from_seed(AUTHORITY_SEED);
    let text = format!(
        "archive {}\nauthority {}\njournal 0\n",
        hex(&ARCHIVE_ID),
        hex(&authority.public())
    );
    let (written, done) = std::sync::mpsc::channel();
    let fifo = trust.to_path_buf();
    let _writer = std::thread::spawn(move || {
        let _ = written.send(std::fs::write(&fifo, text));
    });
    assert!(
        matches!(done.recv_timeout(Duration::from_secs(60)), Ok(Ok(()))),
        "the trust file was not read:\n{}",
        log(log_path)
    );
}

/// karyos#1356, R-CORE-35 (quantstratum-docs:
/// karyos/design/ipc-admission-server.md, "Readiness"): `karyosd` serves
/// its admission socket while its Archive starts. It answers probes, and
/// it holds a client's `Hello` until it has started.
///
/// The start is held open for as long as the test needs, with no timing:
/// the trust file is a FIFO, the Archive's start reads it before it opens
/// its catalog, and that read ends when the test has written the file.
/// Until then every probe, more of them than the socket's backlog holds,
/// is answered `starting` within its timeout; a client that connects is
/// not admitted; and the start line is not logged. After it the start
/// line is logged, the probe reads `ready`, and the client's one `Hello`,
/// made during the start, is admitted. That client subscribes to the
/// stream recorded at boot and then publishes on it: with a subscriber
/// its offers are accepted whether or not the recording has joined, so
/// the replay from the recording's start holds its first message only
/// because no client exchanges anything before the boot recording has
/// joined. Six more clients wait for the start beside it, more than
/// `--max-pending-hellos`: none is refused, and each is admitted after
/// the start on the connection it made, as each was at main once karyosd
/// accepted it from the listen backlog.
#[test]
fn karyosd_answers_probes_and_holds_a_client_until_its_archive_has_started() {
    /// More probes than connections wait in the admission socket's
    /// backlog: unanswered, they would fill it (five did at main).
    const PROBES: usize = 12;
    /// The other clients that wait for the start: more than karyosd's
    /// `--max-pending-hellos` (4), which is also its listen backlog.
    const OTHERS: usize = 6;
    const STARTED: &str = "karyosd started";

    let HeldStart {
        dir,
        root,
        trust,
        log_path,
        mut daemon,
        ..
    } = HeldStart::new("starting", &[]);

    // The start is held: each probe is answered, and says so.
    for nth in 0..PROBES {
        assert_eq!(
            probe(&dir),
            ("starting".to_owned(), Some(1)),
            "probe {nth} of a karyosd that is starting:\n{}",
            log(&log_path)
        );
    }

    // More clients connect during the start than karyosd lets wait for
    // their `Hello` (`--max-pending-hellos`, 4, also its listen backlog):
    // at main they waited in the backlog, or retried their connect, and
    // were admitted once karyosd had started, so none of them is refused
    // here. Each connects once and stays until the test ends.
    let leave = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (other, others) = std::sync::mpsc::channel();
    let waiting: Vec<_> = (0..OTHERS)
        .map(|_| {
            let (dir, other, leave) = (dir.clone(), other.clone(), leave.clone());
            std::thread::spawn(move || {
                let context = Context::builder()
                    .dir(&dir)
                    .timeout(Duration::from_secs(120))
                    .build()
                    .unwrap();
                let connected = Client::connect(context);
                let _ = other.send(connected.as_ref().map(|_| ()).map_err(ToString::to_string));
                if let Ok(mut client) = connected {
                    while !leave.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = client.poll();
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            })
        })
        .collect();
    drop(other);

    // One more client connects during the start, once, with an attach
    // timeout longer than the test holds the start. Once admitted it
    // subscribes to
    // the stream recorded at boot, publishes on it and reads what it
    // published, then replays the recording from its start. Its
    // subscription comes first: a publisher alone is not accepted until
    // the recording has joined, and one with a subscriber is.
    let (admitted, was_admitted) = std::sync::mpsc::channel();
    let client_dir = dir.clone();
    let client = std::thread::spawn(move || {
        let context = Context::builder()
            .dir(&client_dir)
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap();
        let mut client = Client::connect(context)
            .unwrap_or_else(|error| panic!("the Hello made while karyosd started: {error}"));
        let _ = admitted.send(());
        let mut subscription = client
            .add_subscription("karyos:ipc", StreamId::new(STREAM))
            .unwrap();
        let mut publication = client
            .add_exclusive_publication("karyos:ipc", StreamId::new(STREAM))
            .unwrap();
        let mut read = Vec::new();
        let (mut sent, start) = (0u32, Instant::now());
        while sent < MESSAGES || read.len() < MESSAGES as usize {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "sent {sent}, read {read:?}"
            );
            let _ = client.poll();
            if sent < MESSAGES {
                match publication.offer(&sent.to_le_bytes()) {
                    Ok(_) => sent += 1,
                    Err(
                        OfferError::NotConnected
                        | OfferError::BackPressured
                        | OfferError::AdminAction,
                    ) => std::thread::sleep(Duration::from_millis(1)),
                    Err(error) => panic!("offer: {error}"),
                }
            }
            let _ = subscription.poll(
                |bytes, _| read.push(u32::from_le_bytes(bytes[..4].try_into().unwrap())),
                MessageLimit::new(16),
            );
        }
        // Listed until what it wrote is stable: the recorder has caught up
        // with every accepted message.
        let written = |listing: &Listing| {
            listing
                .recordings
                .first()
                .map(|recorded| match recorded.state {
                    RecordingState::Recording { written, .. } => written,
                    _ => 0,
                })
        };
        let mut listing = list(&mut client);
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(60), "{listing:?}");
            std::thread::sleep(Duration::from_millis(50));
            let again = list(&mut client);
            let stable = written(&again).is_some() && written(&again) == written(&listing);
            listing = again;
            if stable {
                break;
            }
        }
        assert_eq!(listing.recordings.len(), 1, "{listing:?}");
        let recorded = &listing.recordings[0];
        let length = written(&listing).unwrap() - recorded.start;
        assert!(
            length > 0,
            "the boot recording holds nothing of what was published: {listing:?}"
        );
        let replay_id = replay(&mut client, recorded.recording_id, recorded.start, length);
        let replayed = read_replay(&client_dir, replay_id, MESSAGES);
        client.remove_publication(publication);
        drop(subscription);
        drop(client);
        (read, replayed)
    });

    // For a second of probes the start is still held, and the client is
    // not admitted: a karyosd that admitted during its start would have
    // answered it within milliseconds.
    let observed = Instant::now();
    while observed.elapsed() < Duration::from_secs(1) {
        assert_eq!(
            probe(&dir),
            ("starting".to_owned(), Some(1)),
            "{}",
            log(&log_path)
        );
        assert!(
            matches!(
                was_admitted.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ),
            "a client was admitted, or its connect failed, while karyosd started:\n{}",
            log(&log_path)
        );
        let other = others.try_recv();
        assert!(
            matches!(other, Err(std::sync::mpsc::TryRecvError::Empty)),
            "one of the other clients was answered while karyosd started: {other:?}\n{}",
            log(&log_path)
        );
    }
    assert!(!log(&log_path).contains(STARTED), "{}", log(&log_path));

    // The start goes on once the trust file can be read.
    release(&trust, &log_path);
    until(&mut daemon, &log_path, "start line", || {
        log(&log_path).contains(STARTED)
    });
    assert_eq!(
        probe(&dir),
        ("ready".to_owned(), Some(0)),
        "{}",
        log(&log_path)
    );

    // The Hello made during the start is admitted now, on the connection
    // it was made on, and logged after the start line.
    assert!(
        was_admitted.recv_timeout(Duration::from_secs(60)).is_ok(),
        "the client that connected during the start was not admitted after it:\n{}",
        log(&log_path)
    );
    for nth in 0..OTHERS {
        assert_eq!(
            others.recv_timeout(Duration::from_secs(60)),
            Ok(Ok(())),
            "other client {nth}, which connected during the start:\n{}",
            log(&log_path)
        );
    }
    // The first clients the log counts come after the start line.
    until(&mut daemon, &log_path, "the clients in the log", || {
        log(&log_path)
            .lines()
            .any(|line| line.contains("clients changed"))
    });
    let logged = log(&log_path);
    let first = logged
        .lines()
        .skip_while(|line| !line.contains(STARTED))
        .find(|line| line.contains("clients changed"))
        .unwrap_or_else(|| panic!("clients were logged before the start line:\n{logged}"));
    assert!(first.contains("before=0"), "{first}\n{logged}");
    assert_eq!(
        logged
            .lines()
            .take_while(|line| !line.contains(STARTED))
            .filter(|line| line.contains("clients changed"))
            .count(),
        0,
        "{logged}"
    );
    // Every message it published was delivered to its subscription, and
    // every one is in the boot recording, from the first: the recording
    // had joined before any client could publish.
    let (read, replayed) = client
        .join()
        .unwrap_or_else(|_| panic!("the client failed:\n{}", log(&log_path)));
    assert_eq!(read, (0..MESSAGES).collect::<Vec<_>>());
    assert_eq!(
        replayed,
        (0..MESSAGES).collect::<Vec<_>>(),
        "the boot recording, replayed from its start:\n{}",
        log(&log_path)
    );
    leave.store(true, std::sync::atomic::Ordering::Relaxed);
    for other in waiting {
        other.join().unwrap();
    }

    assert!(daemon.stop().success(), "{}", log(&log_path));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1355 (owner decision D82), R-CORE-35: a `karyosd` whose start is
/// not complete at its startup deadline exits at that deadline. The start
/// is held open and never let go, so nothing but the deadline can end it:
/// `karyosd` prints the error on standard error and exits with status 2,
/// no sooner than its `--startup-timeout` and within a bound that only a
/// start waited for would pass. It never logs its start line, a client
/// that connected during the start is not admitted (its connection closes
/// unanswered), and the socket answers nobody afterwards.
///
/// Its exit ended the Archive's start where it was, as a crash would. A
/// second `karyosd` on the same directories, its start let go this time,
/// starts, reads ready and admits a client.
///
/// The Archive's directory is made to hold what an exit between a catalog
/// record and its chain record leaves (karyos#1365): two recordings
/// started and stopped that no journal chains. The exit at the deadline
/// leaves that catalog byte for byte, and the second `karyosd` chains its
/// four records and logs the warning once, with the count. The start is
/// held before the Archive opens its catalog, so the exit here does not
/// itself land between a record and its chain record: the directory
/// stands for one that did.
#[test]
fn karyosd_exits_at_its_startup_deadline_and_starts_again_afterwards() {
    const STARTED: &str = "karyosd started";
    /// The deadline: long enough for a client to connect during the start
    /// on a loaded host. The test fails if it does not.
    const DEADLINE: Duration = Duration::from_secs(2);
    /// Far more than the deadline, and what a start that waited for its
    /// Archive would pass: this one is never let go.
    const BOUND: Duration = Duration::from_secs(40);

    let HeldStart {
        dir,
        root,
        trust,
        log_path,
        mut daemon,
        spawned,
    } = HeldStart::spawned("deadline", &["--startup-timeout", "2s"]);
    // A client says Hello during the start and waits far longer than the
    // test lasts. While karyosd does not listen yet it tries again
    // (karyos#1719), until the deadline counted from the spawn. It starts
    // before the writes below, which a slow disk can make last.
    let (heard, was_heard) = std::sync::mpsc::channel();
    let client_dir = dir.clone();
    let client = std::thread::spawn(move || {
        let outcome = closed_unanswered(&client_dir, spawned + DEADLINE);
        let _ = heard.send((outcome, Instant::now()));
    });

    // The held start has not opened its catalog, and never will.
    let catalog = root.join("archive").join(karyos_archive::catalog::CATALOG);
    unchained_catalog(&root.join("archive"), &[STREAM, STREAM], 2);
    let left = std::fs::read(&catalog).unwrap();

    // Nobody lets the start go. karyosd exits all the same, at its
    // deadline, with the status of a startup error, and says why.
    let status = loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            spawned.elapsed() < BOUND,
            "karyosd did not exit at its startup deadline:\n{}",
            log(&log_path)
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let lasted = spawned.elapsed();
    let text = log(&log_path);
    assert_eq!(status.code(), Some(2), "{text}");
    assert!(
        lasted >= DEADLINE,
        "karyosd exited after {lasted:?}:\n{text}"
    );
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.starts_with("karyosd: startup deadline missed: the start was not complete after "),
        "{text}"
    );
    // The step under way: the trust file is read before the agent's
    // catalog is opened (karyos#1422).
    assert!(
        text.trim_end().ends_with(
            "past --startup-timeout 2s, during the Archive's start, before the open of its catalog"
        ),
        "{text}"
    );
    assert!(!text.contains(STARTED), "{text}");
    assert!(!text.contains("clients changed"), "{text}");
    // The exit left the catalog as it was.
    assert_eq!(std::fs::read(&catalog).unwrap(), left, "{text}");

    // The client reached karyosd and was never answered: its connection was
    // closed, and nothing else passes. A client that was refused, by the
    // socket or by karyosd, says nothing about the deadline (karyos#1719).
    let (outcome, ended) = was_heard
        .recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|error| panic!("the client still waits: {error}\n{text}"));
    assert_eq!(
        outcome,
        Ok(()),
        "the client that waited for the start:\n{text}"
    );
    // A weaker check: the time counts from right before the spawn, and
    // karyosd's deadline from its own start, a little later. A close that
    // comes early by less than that is not seen here.
    let waited = ended.duration_since(spawned);
    assert!(
        waited >= DEADLINE,
        "the client's connection was closed {waited:?} after the spawn:\n{text}"
    );
    client.join().unwrap();
    let probed = probe(&dir);
    assert_eq!(probed.status, Some(3), "{probed:?}\n{text}");

    // The same directories start again: this start is let go.
    let second_log = root.join("second.log");
    let mut daemon = HeldStart::again(&dir, &root, &["--startup-timeout", "120s"], &second_log);
    release(&trust, &second_log);
    until(&mut daemon, &second_log, "start line", || {
        log(&second_log).contains(STARTED)
    });
    assert_eq!(
        probe(&dir),
        ("ready".to_owned(), Some(0)),
        "{}",
        log(&second_log)
    );
    drop(connect(&dir));
    assert!(daemon.stop().success(), "{}", log(&second_log));
    let logged = log(&second_log);
    assert!(!logged.contains("startup deadline missed"), "{logged}");
    // This start chained the four records the catalog held unchained, and
    // said so once, with the count.
    let chained: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains(CHAINED))
        .collect();
    assert_eq!(chained.len(), 1, "{logged}");
    assert!(chained[0].contains(" WARN "), "{}", chained[0]);
    assert!(chained[0].contains("catalog_records=4"), "{}", chained[0]);

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1355: a held start under a raised deadline serves. With
/// `--startup-timeout 120s` the probe reads `starting` for the second the
/// start is held, then `karyosd` logs its start line, reads `ready` and
/// admits the client that waited.
#[test]
fn karyosd_serves_when_its_start_ends_within_a_raised_startup_timeout() {
    const STARTED: &str = "karyosd started";
    let HeldStart {
        dir,
        root,
        trust,
        log_path,
        mut daemon,
        ..
    } = HeldStart::new("deadline-raised", &["--startup-timeout", "120s"]);

    let (connected, was_connected) = std::sync::mpsc::channel();
    let (leave, left) = std::sync::mpsc::channel::<()>();
    let client_dir = dir.clone();
    let client = std::thread::spawn(move || {
        let context = Context::builder()
            .dir(&client_dir)
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap();
        let connect = Client::connect(context);
        let _ = connected.send(connect.as_ref().map(|_| ()).map_err(ToString::to_string));
        // Attached until the test has seen it.
        let _ = left.recv();
        drop(connect);
    });

    let held = Instant::now();
    while held.elapsed() < Duration::from_secs(1) {
        assert_eq!(
            probe(&dir),
            ("starting".to_owned(), Some(1)),
            "{}",
            log(&log_path)
        );
    }
    release(&trust, &log_path);
    until(&mut daemon, &log_path, "start line", || {
        log(&log_path).contains(STARTED)
    });
    assert_eq!(
        probe(&dir),
        ("ready".to_owned(), Some(0)),
        "{}",
        log(&log_path)
    );
    assert_eq!(
        was_connected.recv_timeout(Duration::from_secs(60)),
        Ok(Ok(())),
        "the client that waited for the start:\n{}",
        log(&log_path)
    );
    let text = log(&log_path);
    assert!(!text.contains("startup deadline missed"), "{text}");
    drop(leave);
    client.join().unwrap();

    assert!(daemon.stop().success(), "{}", log(&log_path));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1365: a `karyosd` says, once per start, what its Archive's
/// start found between the catalog and the integrity journal.
///
/// The directories are made, not left by a kill. The first catalog holds
/// two recordings started and stopped that no journal chains, as an
/// earlier run that died between each record and its chain record leaves
/// them: the first `karyosd` chains the four records and logs one warning
/// with the count; the second, after a clean stop, logs nothing.
///
/// Recording 1's `Started` is then replaced in the catalog by that of a
/// recording 1 on another stream, so the journal chains a `Started` of
/// recording 1 that the catalog does not hold, and the start of a
/// recording 3 the journal knows nothing of is appended. The third
/// `karyosd` chains recording 3's start, which is
/// such a leftover (one warning, count 1), and logs one error that names
/// recording 1 and does not chain its record; the fourth logs the error
/// again and no warning.
///
/// Last, recording 1's own `Started` is put back and the stop the third
/// run settled for recording 3, which that run chained, is cut from the
/// catalog: every record the catalog holds is chained, and the fifth
/// `karyosd` still logs the error, naming recording 3 with no record left
/// unchained, and no warning.
///
/// Both lines come from the first duty cycle after the start line, so
/// each run answers a probe, which a duty cycle does, before it is
/// stopped.
#[test]
fn karyosd_logs_what_its_start_found_between_catalog_and_journal() {
    use karyos_archive::catalog::CATALOG;

    const STARTED: &str = "karyosd started";
    const CONFLICT: &str = "archive catalog and integrity journal disagree";

    /// The byte range of each record of the catalog log `bytes`, by the
    /// envelope of ADR-0093: a header of 16 bytes, then for each record
    /// its kind and its payload's length, 2 bytes each, the payload and a
    /// CRC of 4.
    fn records(bytes: &[u8]) -> Vec<core::ops::Range<usize>> {
        let mut ranges = Vec::new();
        let mut at = 16;
        while at < bytes.len() {
            let length = usize::from(u16::from_le_bytes([bytes[at + 2], bytes[at + 3]]));
            ranges.push(at..at + 4 + length + 4);
            at += 4 + length + 4;
        }
        ranges
    }

    /// A new catalog in `archive`, as [`unchained_catalog`] makes it.
    fn catalog(archive: &Path, streams: &[i32], stopped: u64) {
        let _ = std::fs::remove_dir_all(archive);
        std::fs::create_dir_all(archive).unwrap();
        unchained_catalog(archive, streams, stopped);
    }

    let dir = dir("chained");
    let archive = dir.with_extension("archive");
    catalog(&archive, &[STREAM, STREAM], 2);

    // Each run: the warning's count, and the conflict line's fields.
    let replaced = ["catalog_records=1", "recordings=1", "listed=[1]"];
    let cut = ["catalog_records=0", "recordings=1", "listed=[3]"];
    let runs = [
        ("first", Some(4), None),
        ("second", None, None),
        ("third", Some(1), Some(replaced)),
        ("fourth", None, Some(replaced)),
        ("fifth", None, Some(cut)),
    ];
    let mut original = Vec::new();
    for (run, chained, conflict) in runs {
        if run == "fifth" {
            // Recording 1's own start again, and the log without its last
            // record, the stop of recording 3.
            let now = std::fs::read(archive.join(CATALOG)).unwrap();
            let held = records(&now);
            assert_eq!(held.len(), 6);
            let mut changed = now[..held[0].start].to_vec();
            changed.extend_from_slice(&original);
            changed.extend_from_slice(&now[held[1].start..held[5].start]);
            std::fs::write(archive.join(CATALOG), &changed).unwrap();
        }
        if run == "third" {
            // The log's own records but the first, which comes from
            // another catalog, as does a third recording's start.
            let other = dir.with_extension("other");
            catalog(&other, &[STREAM + 1, STREAM, STREAM], 0);
            let mine = std::fs::read(archive.join(CATALOG)).unwrap();
            let theirs = std::fs::read(other.join(CATALOG)).unwrap();
            let (own, others) = (records(&mine), records(&theirs));
            assert_eq!((own.len(), others.len()), (4, 3));
            original = mine[own[0].clone()].to_vec();
            let mut changed = mine[..own[0].start].to_vec();
            changed.extend_from_slice(&theirs[others[0].clone()]);
            changed.extend_from_slice(&mine[own[1].start..]);
            changed.extend_from_slice(&theirs[others[2].clone()]);
            std::fs::write(archive.join(CATALOG), &changed).unwrap();
            let _ = std::fs::remove_dir_all(&other);
        }
        let log_path = dir.with_extension(format!("{run}.log"));
        let mut daemon = Daemon::start(&dir, &archive, &[], &log_path);
        until(&mut daemon, &log_path, "the start line", || {
            log(&log_path).contains(STARTED)
        });
        assert_eq!(
            probe(&dir),
            ("ready".to_owned(), Some(0)),
            "{run}:\n{}",
            log(&log_path)
        );
        assert!(daemon.stop().success(), "{run}:\n{}", log(&log_path));
        let logged = log(&log_path);
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains(CHAINED))
            .collect();
        match chained {
            Some(count) => {
                assert_eq!(lines.len(), 1, "{run}:\n{logged}");
                assert!(lines[0].contains(" WARN "), "{run}: {}", lines[0]);
                assert!(
                    lines[0].contains(&format!("catalog_records={count}")),
                    "{run}: {}",
                    lines[0]
                );
            }
            None => assert!(lines.is_empty(), "{run}:\n{logged}"),
        }
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains(CONFLICT))
            .collect();
        if let Some(fields) = conflict {
            assert_eq!(lines.len(), 1, "{run}:\n{logged}");
            assert!(lines[0].contains("ERROR"), "{run}: {}", lines[0]);
            for field in fields {
                assert!(lines[0].contains(field), "{run}: {field}: {}", lines[0]);
            }
            assert!(!lines[0].contains("stopped"), "{run}: {}", lines[0]);
        } else {
            assert!(lines.is_empty(), "{run}:\n{logged}");
        }
    }
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The traced messages a [`network_traced`] run carries.
const NETWORK_MESSAGES: u32 = 16;

/// What a [`network_traced`] run left.
struct NetworkTraced {
    /// The daemon's log.
    text: String,
    /// The trace recording's time evidence entries.
    entries: Vec<karyos_archive::integrity::time_evidence::Entry>,
    /// What `karyos-catalog verify` printed for the archive.
    shown: String,
}

/// The number field `name` of a log line.
fn field(line: &str, name: &str) -> u64 {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {line:?}"))
}

/// Runs `karyosd --network on --trace-network` recording its trace
/// journal with time evidence against a trace clock of `granularity` ns,
/// and carries [`NETWORK_MESSAGES`] traced messages over a `karyos:udp`
/// publication to a subscription of the same driver, within one
/// calibration and one UTC reference; the later calibration and reference
/// reach past them. No client stamps a record: each message carries a
/// trace extension and no client has a trace agent, so every record of the
/// recording is the daemon's own (`SenderPickup`, `ReceiverCommit`),
/// stamped in the daemon's process with the step its host clock measured
/// there (karyos#1377). `None` where the time identity is unreadable.
fn network_traced(name: &str, granularity: u64) -> Option<NetworkTraced> {
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::anchor::LedgerAnchorStore;
    use karyos_archive::integrity::time_evidence::read_sealed;
    use karyos_client::{Client, Context, MessageLimit, StreamId};
    use karyos_protocol::frame::TraceExtension;
    use karyos_sys::log_buffer::AppendOptions;

    if no_time_identity() {
        return None;
    }
    let dir = dir(name);
    let root = dir.with_extension("root");
    let _ = std::fs::remove_dir_all(&root);
    let archive = root.join("archive");
    let journal = root.join("calibrations");
    let time_anchors = root.join("time-anchors");
    for path in [&archive, &time_anchors] {
        std::fs::create_dir_all(path).unwrap();
    }
    // The entries' anchor store must be there for verify to read it.
    drop(LedgerAnchorStore::open(StdDisk, &time_anchors, OPERATOR).unwrap());
    let tracking = root.join("tracking");
    std::fs::write(
        &tracking,
        "A29FC87B,ntp.example,2,1700000000.0,0.000001,0,0,0,0.001,0.002,0.0001,0.0002,64,Normal\n",
    )
    .unwrap();
    let trace_clock = format!("5:boot:{granularity}");
    let log_path = root.join("daemon.log");
    let mut daemon = Daemon::start(
        &dir,
        &archive,
        &[
            "--network",
            "on",
            "--trace-network",
            "--archive-time-evidence",
            "--archive-calibration-journal",
            journal.to_str().unwrap(),
            "--archive-trace-record",
            "50:1",
            "--archive-trace-clock",
            &trace_clock,
            // Longer than this test's feed takes to publish past a range:
            // the ranges are produced while the daemon runs
            // (karyos#1390).
            "--archive-calibration-wait",
            "30s",
            "--archive-seal-interval",
            "200ms",
        ],
        &log_path,
    );
    // The publisher, once the daemon's socket answers.
    let start = Instant::now();
    let mut publisher = loop {
        match karyos_client::ipc::attach(&dir, Duration::from_secs(5), 16) {
            Ok(client) => break client,
            Err(error) => {
                assert!(start.elapsed() < Duration::from_secs(10), "attach: {error}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let context = Context::builder()
        .dir(&dir)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut subscriber = Client::connect(context).unwrap();
    // Let the driver bind an ephemeral loopback port directly via port 0 so it
    // owns the socket from the start, avoiding the TOCTOU window where probing
    // and dropping a candidate UDP port lets a concurrent test bind it before
    // the daemon does (karyos#1482).
    let mut reading = subscriber
        .add_subscription("karyos:udp?endpoint=127.0.0.1:0", StreamId::new(7))
        .unwrap();
    let bound = reading.bound_address().unwrap();
    assert_eq!(
        bound.ip(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
    assert_ne!(bound.port(), 0);
    let _ = publisher
        .add_network_publication(
            &format!("karyos:udp?endpoint={bound}|interface=127.0.0.1"),
            7,
            false,
        )
        .unwrap();
    let mut grant = None;
    while grant.is_none() {
        assert!(start.elapsed() < Duration::from_secs(20), "no grant");
        let _ = subscriber.poll();
        let _ = publisher.poll(usize::MAX, |completion| {
            if let Outcome::Fetchable(fetchable) = completion.outcome {
                grant = Some(fetchable);
            }
        });
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut publication = publisher.take_publication(&grant.unwrap()).unwrap();
    // The image joins where it attaches, and the network journals are
    // open by then: on each side when its end of the stream came up.
    while reading.image_count() == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "no image");
        let _ = subscriber.poll();
        let _ = publisher.poll(usize::MAX, |_| {});
        let _ = reading.poll(|_, _| {}, MessageLimit::new(0));
        std::thread::sleep(Duration::from_millis(1));
    }

    // One calibration and one UTC reference valid over every record.
    reference_now(&journal, &tracking, 60_000);
    let c1 = calibrate_monotonic(&journal, 5_000);
    let (mut sent, mut seen) = (0u32, 0u32);
    while seen < NETWORK_MESSAGES {
        assert!(
            karyos_sys::host_clock::host_monotonic_ns() < c1,
            "C1 ended: sent {sent}, seen {seen}\n{}",
            log(&log_path)
        );
        if sent < NETWORK_MESSAGES {
            let mut extension = [0u8; 64];
            TraceExtension {
                extension_flags: 0,
                trace_id: [u64::from(sent) + 1, 6],
                span_id: 2,
                parent_span_id: 0,
                message_id: u64::from(sent) + 1,
            }
            .encode(&mut extension)
            .unwrap();
            let options = AppendOptions {
                extension: Some(extension),
                ..AppendOptions::default()
            };
            if let Ok(karyos_client::OfferOutcome::Accepted { .. }) =
                publication.offer_with(&sent.to_le_bytes(), options)
            {
                sent += 1;
            }
        }
        let _ = subscriber.poll();
        let _ = publisher.poll(usize::MAX, |_| {});
        let _ = reading
            .poll(|_, _| seen += 1, MessageLimit::new(16))
            .unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    // The later records, past every observation.
    monotonic_past(c1);
    let _ = calibrate_monotonic(&journal, 5_000);
    reference_now(&journal, &tracking, 10_000);
    std::thread::sleep(Duration::from_millis(1_500));
    drop((reading, publication, subscriber, publisher));
    assert!(daemon.stop().success(), "{}", log(&log_path));
    let text = log(&log_path);
    let entries = read_sealed(StdDisk, &archive).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
        .arg("verify")
        .arg(&archive)
        .arg("--time-requirement")
        .arg(format!("1000000000:{granularity}"))
        .arg("--time-anchors")
        .arg(format!("{}={}", hex(&OPERATOR), time_anchors.display()))
        .output()
        .unwrap();
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
    Some(NetworkTraced {
        text,
        entries,
        shown,
    })
}

/// ADR-0117 with `--trace-network`, end to end (karyos#1377): the records
/// `karyosd` itself stamps for its network journals get time evidence
/// when the declared granularity covers the step the daemon's own process
/// measures. Declared at 1 ms, above that step on any clock source (`tsc`
/// tens of ns, `hpet` 2 us at most), every entry of the recording names
/// the declared clock and is bounded, the daemon logs neither line of the
/// records past the granularity, and verify names none.
#[test]
fn karyosd_gives_its_own_network_trace_records_time_evidence() {
    use karyos_archive::integrity::time_evidence::NO_BOUND;

    let granularity = 1_000_000;
    let Some(run) = network_traced("network-traced", granularity) else {
        return;
    };
    let (text, entries, shown) = (&run.text, &run.entries, &run.shown);
    // Both ends recorded each message, a pickup and a commit: the mirror
    // published those records, beside the stream's own messages.
    let published = text
        .lines()
        .find(|line| line.contains("trace mirror published"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        field(published, "published") >= 2 * u64::from(NETWORK_MESSAGES),
        "{text}"
    );
    assert_eq!(field(published, "losses"), 0, "{text}");
    assert!(!entries.is_empty(), "{text}");
    for entry in entries {
        assert_eq!(entry.clock[..4], [0, 0, 0, 5], "{entries:#?}");
        assert_eq!(entry.granularity, granularity, "{entries:#?}");
        assert_ne!(entry.bound_max_ns, NO_BOUND, "{entries:#?}");
    }
    assert!(
        !text.contains(PAST_FIRST) && !text.contains(PAST_TOTALS),
        "{text}"
    );
    assert!(!shown.contains("past the declared granularity"), "{shown}");
    assert!(!shown.contains("clock 0:0"), "{shown}");
}

/// karyos#1377 for the daemon's own records: with `--trace-network`,
/// `karyosd` stamps its network journals in its own process, so a declared
/// granularity below the step that process measures leaves them out of
/// session with no client involved. Declared at 1 ns (a measured step of
/// 1 ns would take two reads of the clock 1 ns apart), every entry of the
/// recording names no clock; the daemon logs the first such record with
/// the uncertainty it states and then the recording's totals, both at
/// the stop of a recording this short (its only segment is sealed then), and
/// verify names the same count and largest uncertainty from the
/// recording's own bytes.
#[test]
fn karyosd_reports_its_own_network_trace_records_past_the_granularity() {
    use karyos_archive::integrity::time_evidence::NO_BOUND;

    let Some(run) = network_traced("network-past", 1) else {
        return;
    };
    let (text, entries, shown) = (&run.text, &run.entries, &run.shown);
    let lines =
        |what: &str| -> Vec<&str> { text.lines().filter(|line| line.contains(what)).collect() };
    let (first, totals) = (lines(PAST_FIRST), lines(PAST_TOTALS));
    assert_eq!((first.len(), totals.len()), (1, 1), "{text}");
    assert!(text.find(PAST_FIRST) < text.find(PAST_TOTALS), "{text}");
    assert!(
        first[0].contains("WARN") && totals[0].contains("WARN"),
        "{text}"
    );
    for line in [first[0], totals[0]] {
        assert_eq!(field(line, "clock_domain"), 5, "{text}");
        assert_eq!(field(line, "granularity_ns"), 1, "{text}");
    }
    let stated = field(first[0], "uncertainty_ns");
    assert!(stated > 1, "{text}");
    let (records, largest) = (
        field(totals[0], "records"),
        field(totals[0], "largest_uncertainty_ns"),
    );
    // Every record of the recording: a pickup and a commit per message.
    assert_eq!(records, 2 * u64::from(NETWORK_MESSAGES), "{text}");
    assert!(largest >= stated, "{text}");
    assert!(totals[0].contains("stopped=true"), "{text}");

    assert!(!entries.is_empty(), "{text}");
    for entry in entries {
        assert_eq!(entry.clock, [0; 5], "{entries:#?}");
        assert_eq!(entry.bound_max_ns, NO_BOUND, "{entries:#?}");
    }
    let recording = entries[0].recording;
    assert!(
        shown.contains(&format!(
            "time recording {recording} clock domain 5: {records} records state an uncertainty \
             past the declared granularity of 1 ns, the largest {largest} ns: out of session, \
             no_evidence"
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "time verdict: no_evidence ({records} records past the declared granularity)"
        )),
        "{shown}"
    );
}

/// karyos#1422 (ADR-0134, decision 6): a start whose deadline passes after
/// the Archive's own start, while `karyosd` reads the calibration journal,
/// names that read on its deadline line, not the Archive's last step. The
/// journal's committed position file is a FIFO nobody writes, so the read
/// waits until `karyosd` exits at its deadline, with status 2. The seal
/// interval is long so that the agent never reads the journal itself.
#[test]
fn karyosd_names_the_calibration_read_when_its_deadline_passes_there() {
    use karyos_archive::integrity::calibration_journal::DURABLE_FILE;

    if no_time_identity() {
        return;
    }
    let run = TraceClocked::new(
        "deadline-calibration-read",
        &[
            "--startup-timeout",
            "2s",
            "--archive-seal-interval",
            "3600s",
        ],
    );
    std::fs::create_dir_all(&run.journal).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(run.journal.join(DURABLE_FILE))
            .status()
            .unwrap()
            .success()
    );
    let log_path = run.root.join("daemon.log");
    let spawned = Instant::now();
    let mut daemon = run.start(&run.dir, &log_path);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            spawned.elapsed() < Duration::from_secs(40),
            "karyosd did not exit at its startup deadline:\n{}",
            log(&log_path)
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let text = log(&log_path);
    assert_eq!(status.code(), Some(2), "{text}");
    assert!(
        text.trim_end().ends_with(
            "past --startup-timeout 2s, during the read of the calibration journal, after the Archive's start"
        ),
        "{text}"
    );
    run.remove();
}

/// karyos#1409: a recording that `--record` starts with no sync of its own
/// is durable at each seal interval, so it is sealed while the daemon
/// runs; one that asks for `segment` is still durable per segment, so
/// beside it, with the same bytes written, it has no seal before its stop.
/// The orderly stop seals both. The bound the daemon states is about two
/// seal intervals; the test waits up to a hundred of them (10 s) for the
/// seal, so that a loaded host does not fail it, and what fails it is a
/// recording that is not sealed while the daemon runs.
///
/// `karyos-catalog verify` runs beside the daemon with no trust file, so
/// it reports a sealed range `inconsistent` for want of trusted evidence
/// and exits 1: what is read from it is only whether a seal covers a range
/// (`seal=`) or none does (`unsealed`).
#[test]
fn a_recording_that_names_no_sync_is_sealed_while_karyosd_runs() {
    /// The stream recorded per segment, beside [`STREAM`].
    const PER_SEGMENT: i32 = 3;

    fn verify(archive: &Path) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_karyos-catalog"))
            .arg("verify")
            .arg(archive)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// `[start, end)` of each line of `shown` about `recording` that
    /// holds `mark`, in position order.
    fn ranges(shown: &str, recording: u64, mark: &str) -> Vec<(u64, u64)> {
        let prefix = format!("recording {recording} [");
        let mut found: Vec<(u64, u64)> = shown
            .lines()
            .filter(|line| line.starts_with(&prefix) && line.contains(mark))
            .map(|line| {
                let inside = line
                    .split_once('[')
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .map(|(inside, _)| inside)
                    .unwrap_or_else(|| panic!("{line}"));
                let (start, end) = inside.split_once(", ").unwrap_or_else(|| panic!("{line}"));
                (start.parse().unwrap(), end.parse().unwrap())
            })
            .collect();
        found.sort_unstable();
        found
    }

    /// Whether seals cover `[0, written)` of `recording` with no gap, and
    /// nothing of it is unsealed.
    fn sealed_to(shown: &str, recording: u64, written: u64) -> bool {
        let mut end = 0;
        for (start, next) in ranges(shown, recording, " seal=") {
            if start != end {
                return false;
            }
            end = next;
        }
        end == written && ranges(shown, recording, " unsealed").is_empty()
    }

    /// The id of the live recording of `stream` and what it wrote.
    fn recorded(listing: &Listing, stream: i32) -> Option<(u64, u64)> {
        listing
            .recordings
            .iter()
            .find(|recorded| recorded.stream_id == stream)
            .and_then(|recorded| match recorded.state {
                RecordingState::Recording { written, .. } => Some((recorded.recording_id, written)),
                _ => None,
            })
    }

    let dir = dir("sync-default");
    let archive = dir.with_extension("archive");
    let _ = std::fs::remove_dir_all(&archive);
    std::fs::create_dir_all(&archive).unwrap();
    let per_segment_stream = format!("{PER_SEGMENT}:{SESSION}");
    let by_default = format!("{STREAM}:{SESSION}");
    let per_segment = format!("{PER_SEGMENT}:{SESSION}:segment");
    let extra = [
        "--archive-seal-interval",
        "100ms",
        "--stream",
        &per_segment_stream,
        "--record",
        &by_default,
        "--record",
        &per_segment,
    ];
    let log_path = dir.with_extension("sync-default.log");
    let mut daemon = Daemon::start(&dir, &archive, &extra, &log_path);
    let mut client = connect(&dir);
    let message = [7u8; 1024];
    for stream in [STREAM, PER_SEGMENT] {
        let mut publication = client
            .add_exclusive_publication("karyos:ipc", StreamId::new(stream))
            .unwrap();
        // Each recording is its stream's required subscriber, so offers
        // are accepted once it has started.
        let (mut sent, start) = (0u32, Instant::now());
        while sent < MESSAGES {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "sent {sent}: {}",
                log(&log_path)
            );
            let _ = client.poll();
            match publication.offer(&message) {
                Ok(_) => sent += 1,
                Err(
                    OfferError::NotConnected | OfferError::BackPressured | OfferError::AdminAction,
                ) => std::thread::sleep(Duration::from_millis(1)),
                Err(error) => panic!("offer: {error}"),
            }
        }
    }
    // Listed until both recorders have caught up: the same bytes in each,
    // and no more between two listings.
    let start = Instant::now();
    let mut before = list(&mut client);
    let ((default_id, written), (segment_id, _)) = loop {
        assert!(start.elapsed() < Duration::from_secs(10), "{before:?}");
        std::thread::sleep(Duration::from_millis(50));
        let again = list(&mut client);
        let stable = |stream| {
            recorded(&again, stream)
                .filter(|(_, written)| *written > 0)
                .filter(|now| recorded(&before, stream) == Some(*now))
        };
        if let (Some(default), Some(segment)) = (stable(STREAM), stable(PER_SEGMENT))
            && default.1 == segment.1
        {
            break (default, segment);
        }
        before = again;
    };

    // While the daemon runs: the recording that names no sync is sealed
    // to its last byte.
    let start = Instant::now();
    let running = loop {
        let shown = verify(&archive);
        if sealed_to(&shown, default_id, written) {
            break shown;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "recording {default_id} is not sealed to {written} while the daemon runs:\n{shown}\n{}",
            log(&log_path)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // Beside it, the recording that asked for `segment` has the same
    // bytes written and no seal: its one segment has not ended.
    assert_eq!(
        ranges(&running, segment_id, " unsealed"),
        [(0, written)],
        "{running}"
    );
    assert!(
        ranges(&running, segment_id, " seal=").is_empty(),
        "{running}"
    );
    assert!(
        daemon.0.try_wait().unwrap().is_none(),
        "the daemon had exited: {}",
        log(&log_path)
    );

    // The orderly stop seals both.
    drop(client);
    assert!(daemon.stop().success(), "{}", log(&log_path));
    let stopped = verify(&archive);
    assert!(sealed_to(&stopped, default_id, written), "{stopped}");
    assert!(sealed_to(&stopped, segment_id, written), "{stopped}");
    let _ = std::fs::remove_dir_all(&archive);
    let _ = std::fs::remove_dir_all(&dir);
}
