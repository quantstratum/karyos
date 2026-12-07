// SPDX-License-Identifier: Apache-2.0

//! A binding of the Archive's client on the facade alone (karyos#1427): a
//! language binding that wraps the Rust API, as karyos-python does, builds
//! on `karyos` with its `archive` feature and nothing else of Karyos. This
//! test stands for one. It names only `karyos` paths
//! (`tests/supported_paths.rs` of this package holds it to that), attaches
//! to a real `karyosd` with an Archive, and does what the C ABI's Archive
//! calls do (connect, list, replay, stop a replay, close): it opens the
//! Archive's control streams, lists the recording of a stream it
//! published, replays it onto a target stream, reads every message back at
//! its position and sees that replay end by itself, stops a second replay
//! that its pace keeps live, and closes.
//!
//! `karyosd` is a process, the binary cargo built from this tree, as in
//! `tests/karyosd_product_harness.rs`, whose steps this follows.
//!
//! Linux only: a client attaches to a driver in another process there.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use karyos::archive::{
    ArchiveConnection, ControlStreams, ListPoll, ListedRecording, ListerConfig, RecordingLister,
    RecordingState, ReplayRate, ReplaySpec, Replayer, ReplayerConfig, ReplayerEvent, Requests,
    ResponseCode, Responses,
};
use karyos::{
    Client, Context, Lane, MessageLimit, OfferError, RemoteClient, SharedTerms, StreamId,
};

/// The recorded stream and its session.
const ORDERS: (i32, i32) = (2, 1);
/// The stream a replay targets.
const TARGET: i32 = 9;
/// The request and response streams of the daemon's Archive.
const ARCHIVE_CONTROL: (i32, i32) = (100, 101);
/// This binding's requester id, the high bits of its correlation ids.
const REQUESTER: u32 = 0x1427;
/// The messages published, then replayed.
const MESSAGES: usize = 16;
/// The pause between the two halves of the messages: the recording holds
/// them in two entries, recorded this far apart, so a replay paced far
/// below the recorded pace holds its second half.
const PAUSE: Duration = Duration::from_millis(300);

/// `--startup-timeout`, and how long the harness waits for the daemon to
/// admit it: longer, so a start that misses its deadline is seen as the
/// daemon's exit.
const STARTUP_TIMEOUT: &str = "20s";
const READY: Duration = Duration::from_secs(30);
/// The bound of every other wait.
const WAIT: Duration = Duration::from_secs(30);
/// How long the daemon may take to exit after `SIGTERM`.
const STOP: Duration = Duration::from_secs(90);
/// The longest path of a Unix socket on Linux, in bytes.
const SOCKET_PATH_MAX: usize = 107;

/// One fresh directory, removed when the test ends however it ends.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("karyosd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `karyosd` process with an Archive that records [`ORDERS`] from its
/// boot, killed when the test ends however it ends.
struct Daemon {
    child: Child,
    dir: PathBuf,
    log: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn start(root: &Root) -> Self {
        let dir = root.join("driver");
        let socket = dir.join("driver.sock");
        assert!(
            socket.as_os_str().len() <= SOCKET_PATH_MAX,
            "{} is longer than a socket path may be: a shorter TMPDIR",
            socket.display()
        );
        let log = root.join("karyosd.log");
        let archive = root.join("karyosd-archive");
        std::fs::create_dir_all(&archive).unwrap();
        let orders = format!("{}:{}", ORDERS.0, ORDERS.1);
        let child = Command::new(env!("CARGO_BIN_EXE_karyosd"))
            .arg("--dir")
            .arg(&dir)
            .args(["--stream", &orders])
            .arg("--archive")
            .arg(&archive)
            .args([
                "--archive-control",
                &format!("{},{}", ARCHIVE_CONTROL.0, ARCHIVE_CONTROL.1),
            ])
            .args(["--archive-anchor-interval", "3600s"])
            .args(["--archive-min-free", "0"])
            .args(["--record", &orders])
            .args(["--startup-timeout", STARTUP_TIMEOUT])
            .args(["--log-level", "warn"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .unwrap();
        Self { child, dir, log }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// The first attach that succeeds is the daemon's readiness.
    fn attach(&mut self) -> Client<RemoteClient> {
        let start = Instant::now();
        loop {
            let context = Context::builder().dir(&self.dir).build().unwrap();
            match Client::connect(context) {
                Ok(client) => return client,
                Err(error) => {
                    if let Some(status) = self.child.try_wait().unwrap() {
                        panic!("karyosd exited at its start: {status:?}\n{}", self.log());
                    }
                    assert!(
                        start.elapsed() < READY,
                        "karyosd never admitted the client: {error:?}\n{}",
                        self.log()
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    /// `SIGTERM` once the client has left, only to a `karyosd` still
    /// unreaped, which must still run, then an orderly exit.
    fn stop(mut self) {
        // A test signals only a child it has not reaped, whose pid is
        // still its own (CONTRIBUTING.md, "Tests that start processes").
        // Read here rather than through the workspace's shared helper,
        // which this file may not name.
        let exited = self.child.try_wait().unwrap();
        assert_eq!(
            exited,
            None,
            "karyosd exited before SIGTERM\n{}",
            self.log()
        );
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < STOP,
                "karyosd did not exit\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(0), "{status:?}\n{}", self.log());
    }
}

/// The recording of [`ORDERS`] once it holds the frame at `end`, the last
/// message's position: written past `end`, since the Archive records whole
/// frames. The listing is asked again until it does.
fn listed(
    client: &mut Client<RemoteClient>,
    lister: &mut RecordingLister<Requests<SharedTerms>, Responses<SharedTerms>>,
    end: u64,
) -> ListedRecording {
    lister.start();
    let start = Instant::now();
    loop {
        let _ = client.poll();
        match lister.poll() {
            ListPoll::Done(listing) => {
                let found = listing.recordings.iter().find(|recording| {
                    (recording.stream_id, recording.session_id) == ORDERS
                        && matches!(recording.state, RecordingState::Recording { .. })
                });
                if let Some(recording) = found
                    && let RecordingState::Recording { written, .. } = recording.state
                    && written > end
                {
                    return recording.clone();
                }
                assert!(start.elapsed() < WAIT, "not recorded to {end}: {listing:?}");
                lister.start();
            }
            ListPoll::Pending | ListPoll::Idle => {
                assert!(start.elapsed() < WAIT, "no listing");
                std::thread::sleep(Duration::from_millis(1));
            }
            other => panic!("the listing was refused: {other:?}"),
        }
    }
}

/// The next event of `replayer`, polling `client` meanwhile.
fn next_event(
    client: &mut Client<RemoteClient>,
    replayer: &mut Replayer<Requests<SharedTerms>, Responses<SharedTerms>>,
) -> ReplayerEvent {
    let start = Instant::now();
    loop {
        let _ = client.poll();
        if let Some(event) = replayer.poll(Instant::now()) {
            return event;
        }
        assert!(start.elapsed() < WAIT, "no answer from the Archive");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A binding lists a recording of a real `karyosd`'s Archive, replays it,
/// reads every message back at its position, and stops a replay, with
/// nothing but `karyos` and its `archive` feature.
#[test]
fn a_binding_lists_and_replays_a_recording_of_karyosd_through_the_facade() {
    let root = Root::new("facade-archive");
    let mut daemon = Daemon::start(&root);
    let mut client = daemon.attach();

    // Publish on the recorded stream.
    let mut orders = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(ORDERS.0))
        .unwrap();
    let mut sent = Vec::with_capacity(MESSAGES);
    for index in 0..MESSAGES {
        if index == MESSAGES / 2 {
            std::thread::sleep(PAUSE);
        }
        let payload = format!("order {index:02}").into_bytes();
        let start = Instant::now();
        let accepted = loop {
            match orders.offer_on(Lane::ZERO, &payload) {
                Ok(accepted) => break accepted,
                Err(
                    refused @ (OfferError::NotConnected
                    | OfferError::BackPressured
                    | OfferError::AdminAction),
                ) => assert!(start.elapsed() < WAIT, "never accepted: {refused:?}"),
                Err(other) => panic!("the offer failed: {other:?}"),
            }
            let _ = client.poll();
            std::thread::yield_now();
        };
        sent.push((accepted.position(), payload));
    }
    let end = sent.last().unwrap().0;

    // The C ABI's connect, then its list.
    let control = ControlStreams::new(ARCHIVE_CONTROL.0, ARCHIVE_CONTROL.1);
    let (requests, responses) = ArchiveConnection::open(&mut client, control)
        .map_err(karyos::Error::from)
        .unwrap()
        .into_transports();
    let mut lister = RecordingLister::new(ListerConfig::new(REQUESTER), requests, responses);
    let recording = listed(&mut client, &mut lister, end);
    assert_eq!(recording.channel, "karyos:ipc");

    // The C ABI's replay: the whole recording, onto TARGET.
    let (requests, responses) = lister.into_transports();
    let mut replayer = Replayer::new(ReplayerConfig::new(REQUESTER), requests, responses);
    let spec = ReplaySpec::new(recording.recording_id, recording.start, TARGET);
    let asked = replayer
        .start(&spec, Instant::now())
        .map_err(karyos::Error::from)
        .unwrap();
    let (replay_id, session_id) = match next_event(&mut client, &mut replayer) {
        ReplayerEvent::Started {
            request,
            replay_id,
            session_id,
        } => {
            assert_eq!(request, asked);
            (replay_id, session_id)
        }
        other => panic!("the replay did not start: {other:?}"),
    };

    // The replay's target, read as a subscription of the facade.
    let mut targets = client.replay_targets();
    let start = Instant::now();
    let granted = loop {
        let _ = client.poll();
        if let Some(granted) = targets.subscribe(TARGET, session_id) {
            break granted;
        }
        assert!(start.elapsed() < WAIT, "the replay's target never came");
        std::thread::sleep(Duration::from_millis(1));
    };
    let mut replay: karyos::Subscription<SharedTerms> = granted.into();
    let mut read: Vec<(u64, Vec<u8>)> = Vec::with_capacity(MESSAGES);
    let start = Instant::now();
    while read.len() < MESSAGES {
        let _ = client.poll();
        let _ = replay.poll(
            |payload, info| read.push((info.position, payload.to_vec())),
            MessageLimit::new(16),
        );
        assert!(
            start.elapsed() < WAIT,
            "the replay gave {} of {MESSAGES} messages",
            read.len()
        );
    }
    assert_eq!(read, sent, "the replay is the recording, at its positions");

    // A second replay, at one millionth of the recorded pace: its second
    // half is due days after its first, so it stays live until stopped.
    let mut paced = ReplaySpec::new(recording.recording_id, recording.start, TARGET);
    paced.rate = ReplayRate::Scaled { ppm: 1 };
    let asked = replayer
        .start(&paced, Instant::now())
        .map_err(karyos::Error::from)
        .unwrap();
    let held = match next_event(&mut client, &mut replayer) {
        ReplayerEvent::Started {
            request, replay_id, ..
        } => {
            assert_eq!(request, asked);
            replay_id
        }
        other => panic!("the paced replay did not start: {other:?}"),
    };
    assert_ne!(held, replay_id);

    // The C ABI's stop of a replay.
    let asked = replayer
        .stop(held, Instant::now())
        .map_err(karyos::Error::from)
        .unwrap();
    match next_event(&mut client, &mut replayer) {
        ReplayerEvent::Stopped {
            request,
            replay_id: stopped,
        } => assert_eq!((request, stopped), (asked, held)),
        other => panic!("the paced replay did not stop: {other:?}"),
    }

    // The first replay ended by itself once it had delivered the whole
    // recording: the Archive no longer knows it.
    let asked = replayer
        .stop(replay_id, Instant::now())
        .map_err(karyos::Error::from)
        .unwrap();
    match next_event(&mut client, &mut replayer) {
        ReplayerEvent::Refused {
            request,
            code: ResponseCode::UnknownReplay,
            ..
        } => assert_eq!(request, asked),
        other => panic!("the drained replay did not end by itself: {other:?}"),
    }

    // The C ABI's close.
    drop(replay);
    drop(targets);
    let (requests, responses) = replayer.into_transports();
    requests.close(&mut client);
    responses.close(&mut client);
    drop(orders);
    drop(client);
    daemon.stop();
}
