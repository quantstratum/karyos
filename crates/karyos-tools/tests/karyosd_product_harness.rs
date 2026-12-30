// SPDX-License-Identifier: Apache-2.0

//! The supported way for a product to test the real conflated path
//! (karyos#1350; owner decision D81 of 2026-12-05): its test starts
//! `karyosd`, attaches through the `karyos` facade and runs a real
//! recording group Gateway of `karyos-archive` over what the daemon
//! serves. `quantstratum-docs: karyos/design/product-acceptance-harness.md`
//! is the document; this test follows its steps, which the comments below
//! name, so that the document cannot rot.
//!
//! The shape is the downstream need of karyos-services#20: a service
//! subscribed to two IPC streams and one conflated stream receives events
//! whose identities match the published positions, lanes and keys, and
//! its recording group's journal holds one event per delivery.
//!
//! Two rules a product's own harness keeps, and this file with it:
//!
//! - It names only `karyos` and `karyos-archive` paths, and nothing of
//!   the facade's low-level module (owner decision D83).
//!   `tests/supported_paths.rs` of this package reads this file and
//!   fails if a word of it is another Karyos crate or that module's
//!   name.
//! - `karyosd` is a process. Here it is the binary cargo built from this
//!   tree, which stands for the signed artifact of the release under
//!   test: a product runs the `karyosd` of the release it pins.
//!
//! And one the daemon imposes: it closes a client that stays silent for
//! its `--client-liveness-timeout`, 10 s by default, and a client is
//! heard when it is polled. So nothing that blocks stands between an
//! attach and a poll: the product's Archive and its group, which wait
//! for syncs, are made before the clients attach, every wait polls every
//! client, the one it does not wait on too, and they leave before the
//! group is stopped.
//!
//! What it does not show, the limits the document states:
//!
//! - No source places a payload by reference to a recording. The
//!   recordings are the daemon's Archive's and the group's journal this
//!   process's, and a recording's word comes only from the Archive of the
//!   Gateway's own process: the payloads are recorded inline, up to
//!   `MAX_INLINE` bytes, and a larger one is recorded unavailable. That
//!   is the supported contract (karyos#1368), with a condition the
//!   product sets: its group's event budget and capture ring must take a
//!   message that large (`INLINE_EVENT`, `INLINE_RING`). The last two
//!   tests hold both sides of it.
//! - A source's publication incarnation is the one the daemon's Archive
//!   lists for the stream's live recording. A harness whose daemon
//!   records nothing declares it: the Gateway records the identity it is
//!   given.
//! - The client's type is `Client<RemoteClient>`: the facade exports the
//!   name for it, and the client is used through `Client`, since
//!   `RemoteClient`'s own methods are not supported surface (karyos#1385).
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

use karyos::{
    Accepted, Client, Context, Lane, OfferError, OfferOptions, Publication, RemoteClient,
    SharedTerms, StreamId, Subscription,
};
use karyos_archive::agent::{AgentConfig, AgentError, ArchiveHandle, NewGroup, StartGroup};
use karyos_archive::client::connection::{ArchiveConnection, ControlStreams};
use karyos_archive::client::list::{ListPoll, ListedRecording, ListerConfig, RecordingLister};
use karyos_archive::control::RecordingState;
use karyos_archive::disk::StdDisk;
use karyos_archive::group::capture::{CaptureConfig, CaptureError};
use karyos_archive::group::gateway::live::{
    Gateway, GatewayStats, Port, RecordingWord, SourceIdentity,
};
use karyos_archive::group::gateway::{
    ClaimCommit, ConflatedId, DeliveryOutcome, Dispatched, Effects, Event, GatewayError,
    GroupGateway, Handler, MessagePayload, PublicationId, SubscriptionId, TimerId,
};
use karyos_archive::group::journal::{GroupJournal, JournalConfig, MIN_SEGMENT_LENGTH};
use karyos_archive::group::record::{
    Capture, EVENT_END, Freshness, GapReason, GroupRecord, MAX_INLINE, MESSAGE_EVENT, Outcome,
    Payload,
};
use karyos_archive::segment::SyncPolicy;

/// The two IPC streams and the conflated stream `karyosd` configures,
/// each with its session.
const ORDERS: (i32, i32) = (2, 1);
const FILLS: (i32, i32) = (3, 1);
const QUOTES: (i32, i32) = (5, 1);
/// The table of [`QUOTES`]: 4 keys, values of at most 16 bytes, a 4 KiB
/// journal.
const QUOTES_TABLE: &str = "5:1:4:16:4k";

/// `--startup-timeout`: how long the daemon's start may take before it
/// exits with status 2. It is the tightest bound here, on purpose: on a
/// disk too slow for this test the start fails first, with the daemon's
/// own line, and every bound below leaves more time for each sync its
/// wait needs than this one does.
const STARTUP_TIMEOUT: &str = "20s";
/// How long the harness waits for the daemon to admit it: longer than
/// [`STARTUP_TIMEOUT`], so a start that misses its deadline is seen as the
/// daemon's exit, not as this wait's end.
const READY: Duration = Duration::from_secs(30);
/// The bound of every other wait. The longest is the listing's: the
/// daemon's Archive lists its boot recordings once they have started,
/// which waits for about as many syncs as the daemon's start did.
const WAIT: Duration = Duration::from_secs(30);
/// `--shutdown-linger`: how long clients have to leave after `SIGTERM`,
/// and how long the daemon's boot recordings have to stop, past which it
/// logs a warning and this test fails on it. Half as long again as
/// [`STARTUP_TIMEOUT`]: that stop waits for more syncs than the start
/// does, so a disk slow enough to fail the stop fails the start first.
const SHUTDOWN_LINGER: &str = "30s";
/// How long the daemon may take to exit: its shutdown linger for the
/// recordings, then for the clients, and its Archive's stop.
const STOP: Duration = Duration::from_secs(90);
/// The longest path of a Unix socket on Linux, in bytes. The daemon
/// binds `driver.sock` in its directory, so this bounds how long that
/// directory's path may be.
const SOCKET_PATH_MAX: usize = 107;

/// The request and response streams of the daemon's Archive.
const ARCHIVE_CONTROL: (i32, i32) = (100, 101);
/// The recording group.
const GROUP: u64 = 1;
const JOURNAL: JournalConfig =
    JournalConfig::new(MIN_SEGMENT_LENGTH, SyncPolicy::Every { interval_ns: 0 });

/// Step 1, directories: one fresh directory per test, removed when the
/// test ends however it ends. The daemon's directory, the product's
/// Archive and its group journals each get their own below it. Its name
/// is short: the daemon's directory holds a socket, whose path has a
/// length limit ([`SOCKET_PATH_MAX`]).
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

/// A `karyosd` process and its log, killed when the test ends however it
/// ends.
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
    /// Step 2, start: the daemon on its own directory, which it makes,
    /// with the streams the product uses, the conflated one's table, an
    /// Archive that records the two IPC streams from boot, the startup
    /// deadline and the shutdown linger. Its log goes to a file the
    /// failures below quote.
    ///
    /// The daemon's directory is checked first: one whose socket path is
    /// too long fails the daemon's start with an OS error that does not
    /// say what to shorten. A harness under a long root gives `--dir` a
    /// short path of its own.
    fn start(root: &Root) -> Self {
        Self::start_with_terms(root, "64k")
    }

    /// [`Daemon::start`] with terms of `term_length`: a stream's largest
    /// message is an eighth of it.
    fn start_with_terms(root: &Root, term_length: &str) -> Self {
        let dir = root.join("driver");
        let socket = dir.join("driver.sock");
        assert!(
            socket.as_os_str().len() <= SOCKET_PATH_MAX,
            "{} is {} bytes, more than the {SOCKET_PATH_MAX} a socket path may have: \
             a shorter temporary directory (TMPDIR), or a shorter --dir",
            socket.display(),
            socket.as_os_str().len()
        );
        let log = root.join("karyosd.log");
        let archive = root.join("karyosd-archive");
        std::fs::create_dir_all(&archive).unwrap();
        let stream = |(stream_id, session_id): (i32, i32)| format!("{stream_id}:{session_id}");
        let child = Command::new(env!("CARGO_BIN_EXE_karyosd"))
            .arg("--dir")
            .arg(&dir)
            .args(["--stream", &stream(ORDERS)])
            .args(["--stream", &stream(FILLS)])
            .args(["--stream", &stream(QUOTES)])
            .args(["--conflation", QUOTES_TABLE])
            .arg("--archive")
            .arg(&archive)
            .args([
                "--archive-control",
                &format!("{},{}", ARCHIVE_CONTROL.0, ARCHIVE_CONTROL.1),
            ])
            .args(["--archive-anchor-interval", "3600s"])
            .args(["--archive-min-free", "0"])
            .args(["--record", &stream(ORDERS)])
            .args(["--record", &stream(FILLS)])
            .args(["--term-length", term_length])
            .args(["--startup-timeout", STARTUP_TIMEOUT])
            .args(["--shutdown-linger", SHUTDOWN_LINGER])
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

    /// Step 3, readiness: the daemon admits no client before its start is
    /// complete, so the first attach that succeeds is the readiness. The
    /// wait ends at the daemon's exit (a missed startup deadline is
    /// status 2, with one line in its log) or at [`READY`].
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

    /// Step 6, stop: `SIGTERM` once every client has left (the system
    /// `kill` tool, so the harness needs no dependency, and only to a
    /// `karyosd` still unreaped, which must still run), then the exit,
    /// which is status 0 for an orderly shutdown. The daemon stops its
    /// boot recordings within [`SHUTDOWN_LINGER`] and warns past it, and
    /// a warning fails the test: the log is expected empty.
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
        assert_eq!(self.log(), "", "karyosd warned");
    }
}

/// The service's handlers act on nothing: it only reads.
struct Inert;

impl Port for Inert {
    fn publication(&self, _: PublicationId) -> (i32, i32) {
        (0, 0)
    }
    fn offer(&mut self, _: PublicationId, _: &[u8]) -> Outcome {
        Outcome::BackPressured
    }
    fn claim(
        &mut self,
        _: PublicationId,
        _: usize,
        _: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> ClaimCommit {
        ClaimCommit::new(Outcome::BackPressured, None)
    }
    fn poll_outcomes(
        &mut self,
        _: PublicationId,
        _: u32,
        _: &mut dyn FnMut(&DeliveryOutcome),
    ) -> u32 {
        0
    }
    fn schedule(&mut self, _: TimerId, _: u64) {}
    fn cancel(&mut self, _: TimerId) {}
}

/// What the service was given: a message of a stream with its identity,
/// or a value of the view with its key, version and freshness.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Message {
        source: SubscriptionId,
        lane: Lane,
        position: u64,
        reserved_value: i64,
        payload: Vec<u8>,
    },
    Value {
        source: ConflatedId,
        key: u32,
        version: u64,
        freshness: Freshness,
        value: Vec<u8>,
    },
}

/// The service: it keeps what it is given, in order.
struct Service(Vec<Seen>);

impl Handler for Service {
    fn on_event(&mut self, event: &Event<'_>, _: &mut dyn Effects) {
        match event {
            Event::Message {
                source,
                lane,
                position,
                reserved_value,
                payload: MessagePayload::Bytes(bytes),
                ..
            } => self.0.push(Seen::Message {
                source: *source,
                lane: *lane,
                position: *position,
                reserved_value: *reserved_value,
                payload: bytes.to_vec(),
            }),
            Event::Conflated {
                source,
                key,
                version,
                freshness,
                value,
            } => self.0.push(Seen::Value {
                source: *source,
                key: *key,
                version: *version,
                freshness: *freshness,
                value: value.to_vec(),
            }),
            other => panic!("neither a message nor a value: {other:?}"),
        }
    }
}

/// What the group's journal holds of one event.
#[derive(Debug, Clone, PartialEq)]
enum Recorded {
    Message {
        group_seq: u64,
        incarnation: u64,
        stream: (i32, i32),
        lane: Lane,
        position: u64,
        reserved_value: i64,
        payload: Vec<u8>,
    },
    Value {
        group_seq: u64,
        stream: (i32, i32),
        key: u32,
        version: u64,
        freshness: Freshness,
        value: Vec<u8>,
    },
}

/// Offers `payload` with `reserved_value`, which on the conflated stream
/// is the key, until the publication takes it. `other` is the client
/// this wait does not use: it is polled too, so that it stays live.
fn offer(
    client: &mut Client<RemoteClient>,
    other: &mut Client<RemoteClient>,
    publication: &mut Publication<SharedTerms>,
    payload: &[u8],
    reserved_value: i64,
) -> Accepted {
    let options = OfferOptions::new().with_reserved_value(reserved_value);
    let start = Instant::now();
    loop {
        let refused = match publication.offer_on_with(Lane::ZERO, payload, options) {
            Ok(accepted) => return accepted,
            Err(
                refused @ (OfferError::NotConnected
                | OfferError::BackPressured
                | OfferError::AdminAction),
            ) => refused,
            Err(other) => panic!("the offer failed: {other:?}"),
        };
        assert!(start.elapsed() < WAIT, "never accepted: {refused:?}");
        let _ = client.poll();
        let _ = other.poll();
        std::thread::yield_now();
    }
}

/// Step 5, the event loop: dispatches until the Gateway gives the service
/// its next event, and returns that event's `group_seq`. Both clients
/// are polled between dispatches.
fn next_event(
    gateway: &mut impl GroupGateway,
    client: &mut Client<RemoteClient>,
    other: &mut Client<RemoteClient>,
    service: &mut Service,
) -> u64 {
    match next_delivery(gateway, client, other, service) {
        Dispatched::Event { group_seq, .. } => group_seq,
        unrecorded => panic!("the event was not recorded: {unrecorded:?}"),
    }
}

/// Dispatches until the Gateway gives the service its next event,
/// recorded or (best effort) not, and returns what the dispatch did.
fn next_delivery(
    gateway: &mut impl GroupGateway,
    client: &mut Client<RemoteClient>,
    other: &mut Client<RemoteClient>,
    service: &mut Service,
) -> Dispatched {
    let start = Instant::now();
    loop {
        match gateway.dispatch(service) {
            Ok(delivered @ (Dispatched::Event { .. } | Dispatched::Uncaptured)) => {
                return delivered;
            }
            // Strict capture refuses while the capture path has no room.
            Ok(Dispatched::Idle) | Err(GatewayError::Refused(_)) => {}
            other => panic!("unexpected dispatch: {other:?}"),
        }
        assert!(
            start.elapsed() < WAIT,
            "no event after {:?}",
            service.0.last()
        );
        let _ = client.poll();
        let _ = other.poll();
        std::thread::yield_now();
    }
}

/// The live recording of each of `streams` in the daemon's Archive, read
/// over the Archive's control streams: its id, its start and the
/// publication it records, whose incarnation is the one a source of that
/// stream names. The boot recordings start through the control path, so
/// the listing is asked again until it holds them: the longest wait
/// here, in which `other`, the client it does not use, is polled too.
fn recordings(
    client: &mut Client<RemoteClient>,
    other: &mut Client<RemoteClient>,
    streams: [(i32, i32); 2],
) -> [ListedRecording; 2] {
    let control = ControlStreams::new(ARCHIVE_CONTROL.0, ARCHIVE_CONTROL.1);
    let (requests, responses) = ArchiveConnection::open(client, control)
        .unwrap()
        .into_transports();
    let mut lister = RecordingLister::new(ListerConfig::new(0x1350), requests, responses);
    lister.start();
    let start = Instant::now();
    let found = loop {
        let _ = client.poll();
        let _ = other.poll();
        match lister.poll() {
            ListPoll::Done(listing) => {
                let live = |stream: (i32, i32)| {
                    listing.recordings.iter().find(|recording| {
                        (recording.stream_id, recording.session_id) == stream
                            && matches!(recording.state, RecordingState::Recording { .. })
                    })
                };
                if let (Some(first), Some(second)) = (live(streams[0]), live(streams[1])) {
                    break [first.clone(), second.clone()];
                }
                assert!(
                    start.elapsed() < WAIT,
                    "the streams are not recorded: {listing:?}"
                );
                lister.start();
            }
            ListPoll::Pending | ListPoll::Idle => {
                assert!(start.elapsed() < WAIT, "no listing");
                std::thread::sleep(Duration::from_millis(1));
            }
            other => panic!("the listing was refused: {other:?}"),
        }
    };
    let (requests, responses) = lister.into_transports();
    requests.close(client);
    responses.close(client);
    found
}

/// A subscription of `stream` as a source of the Gateway, its identity
/// the incarnation of the publication the daemon's Archive records for
/// that stream. The Archive that records the stream is the daemon's, not
/// this process's, so the source's word names no recording and its
/// payloads are recorded inline (karyos#1368).
fn source(
    gateway: &mut Gateway<Inert, impl FnMut() -> u64>,
    subscription: Subscription<SharedTerms>,
    stream: (i32, i32),
    recorded: &ListedRecording,
) -> SubscriptionId {
    assert_eq!((recorded.stream_id, recorded.session_id), stream);
    let identity = SourceIdentity::new(recorded.source.incarnation, stream.0, stream.1, Lane::ZERO);
    gateway
        .add_subscription(
            Box::new(subscription),
            identity,
            std::sync::Arc::new(RecordingWord::new()),
        )
        .unwrap()
}

/// A service on two IPC streams and one conflated stream of a real
/// `karyosd`, through a real Gateway: each event carries the identity of
/// what was published (the stream's source, the lane, the position and
/// the reserved value; the view, the key, a version that grows and its
/// freshness), in the order the Gateway took them, and the recording
/// group's journal holds one event per delivery with the same identity.
#[test]
fn a_service_reads_two_streams_and_a_conflated_stream_of_karyosd_through_a_gateway() {
    let root = Root::new("gateway");
    let mut daemon = Daemon::start(&root);

    // The service's recording group: an Archive of the product's process
    // keeps its journal, and the Gateway writes through its sender. Made
    // before the clients attach: it waits for syncs, and a client that
    // is not polled for the daemon's liveness timeout is closed.
    let groups = root.join("groups");
    std::fs::create_dir_all(&groups).unwrap();
    let archive_dir = root.join("archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    let archive = ArchiveHandle::spawn(StdDisk, &archive_dir, AgentConfig::default()).unwrap();
    let sender = archive
        .start_group({
            let mut start = StartGroup::new(
                GROUP,
                groups.clone(),
                JOURNAL,
                CaptureConfig::new(1 << 16, 4096, 64),
            );
            start.new = Some(NewGroup::new(
                1,
                64,
                Capture::Strict,
                b"karyosd-product-harness".to_vec(),
            ));
            start
        })
        .unwrap();
    let waiter = sender.waiter();

    // Step 3, readiness: the first attach that succeeds.
    let mut reader = daemon.attach();
    let mut writer = daemon.attach();

    // Step 4, the supported surface. The service's side: two
    // subscriptions and the view of the conflated stream's table.
    let orders = reader
        .add_subscription("karyos:ipc", StreamId::new(ORDERS.0))
        .unwrap();
    let fills = reader
        .add_subscription("karyos:ipc", StreamId::new(FILLS.0))
        .unwrap();
    let quotes = reader
        .add_conflated_subscription("karyos:ipc", StreamId::new(QUOTES.0))
        .unwrap();
    // The writers' side, another client: an ordinary publication of each
    // stream. The conflated stream's writer is one too: its offers name
    // their key as the reserved value.
    let mut to_orders = writer
        .add_exclusive_publication("karyos:ipc", StreamId::new(ORDERS.0))
        .unwrap();
    let mut to_fills = writer
        .add_exclusive_publication("karyos:ipc", StreamId::new(FILLS.0))
        .unwrap();
    let mut to_quotes = writer
        .add_exclusive_publication("karyos:ipc", StreamId::new(QUOTES.0))
        .unwrap();

    let started = Instant::now();
    let clock = move || u64::try_from(started.elapsed().as_nanos()).unwrap();
    let mut gateway = Gateway::new(Inert, clock, sender, Capture::Strict, 1, 4096, 4).unwrap();
    // The publications the daemon's Archive records, from its catalog:
    // each source names the incarnation listed for its stream.
    let [orders_recorded, fills_recorded] = recordings(&mut reader, &mut writer, [ORDERS, FILLS]);
    assert_ne!(
        orders_recorded.recording_id, fills_recorded.recording_id,
        "one recording for two streams"
    );
    let orders = source(&mut gateway, orders, ORDERS, &orders_recorded);
    let fills = source(&mut gateway, fills, FILLS, &fills_recorded);
    let quotes = gateway
        .add_conflated(Box::new(quotes), QUOTES.0, QUOTES.1)
        .unwrap();

    // Step 5: one offer, then the event it makes, so the order is the
    // test's. A stream's event names its source, lane, position and
    // reserved value; the view's its key, version and freshness.
    let mut service = Service(Vec::new());
    let mut seqs = Vec::new();
    let mut expected = Vec::new();
    let message = |source, accepted: Accepted, reserved_value, payload: &[u8]| Seen::Message {
        source,
        lane: accepted.lane(),
        position: accepted.position(),
        reserved_value,
        payload: payload.to_vec(),
    };

    let first = offer(&mut writer, &mut reader, &mut to_orders, b"order 1", 7);
    seqs.push(next_event(
        &mut gateway,
        &mut reader,
        &mut writer,
        &mut service,
    ));
    expected.push(message(orders, first, 7, b"order 1"));
    assert_eq!(service.0, expected);

    let accepted = offer(&mut writer, &mut reader, &mut to_fills, b"fill 1", 9);
    seqs.push(next_event(
        &mut gateway,
        &mut reader,
        &mut writer,
        &mut service,
    ));
    expected.push(message(fills, accepted, 9, b"fill 1"));
    assert_eq!(service.0, expected);

    // The view: key 1 written twice, then key 3. Each value is the one
    // written, fresh, and a key's version grows.
    let written: [(u32, &[u8]); 3] = [(1, b"bid 10"), (1, b"bid 11"), (3, b"ask 12")];
    let mut versions = Vec::new();
    for (key, value) in written {
        let _ = offer(
            &mut writer,
            &mut reader,
            &mut to_quotes,
            value,
            i64::from(key),
        );
        seqs.push(next_event(
            &mut gateway,
            &mut reader,
            &mut writer,
            &mut service,
        ));
        let Some(Seen::Value { version, .. }) = service.0.last() else {
            panic!("not a value: {:?}", service.0.last());
        };
        let version = *version;
        versions.push(version);
        expected.push(Seen::Value {
            source: quotes,
            key,
            version,
            freshness: Freshness::Fresh,
            value: value.to_vec(),
        });
        assert_eq!(service.0, expected);
    }
    assert!(
        versions[0] < versions[1],
        "key 1's version did not grow: {versions:?}"
    );

    let second = offer(&mut writer, &mut reader, &mut to_orders, b"order 2", -1);
    seqs.push(next_event(
        &mut gateway,
        &mut reader,
        &mut writer,
        &mut service,
    ));
    assert!(
        second.position() > first.position(),
        "the second order is not after the first: {second:?}, {first:?}"
    );
    expected.push(message(orders, second, -1, b"order 2"));
    assert_eq!(service.0, expected);

    // One event of the group per delivery, numbered from the group's
    // first, and durable in the journal.
    let last = u64::try_from(expected.len()).unwrap();
    assert_eq!(seqs, (1..=last).collect::<Vec<_>>());
    let start = Instant::now();
    while waiter
        .wait_durable(last, Duration::from_millis(20))
        .is_err()
    {
        assert!(start.elapsed() < WAIT, "the group never became durable");
        let _ = reader.poll();
        let _ = writer.poll();
    }

    // Both clients are still served. The daemon closes a client it has
    // not heard for its liveness timeout, and a writer's offers go
    // through all the same: only a request shows it.
    for (name, served) in [
        (
            "reader",
            reader
                .add_subscription("karyos:ipc", StreamId::new(ORDERS.0))
                .map(drop),
        ),
        (
            "writer",
            writer
                .add_subscription("karyos:ipc", StreamId::new(ORDERS.0))
                .map(drop),
        ),
    ] {
        assert!(served.is_ok(), "the daemon closed the {name}: {served:?}");
    }

    // Step 6, stop and cleanup: every handle and client, then the group
    // and the product's Archive, whose stops wait for syncs and so come
    // once the clients have left, then the daemon, which exits 0 with
    // nothing in its log.
    drop(gateway);
    drop((to_orders, to_fills, to_quotes));
    let _ = reader.poll();
    let _ = writer.poll();
    drop((reader, writer));
    let _ = archive.stop_group(GROUP).unwrap();
    archive.shutdown().unwrap();
    daemon.stop();

    // The journal, read back: each delivery's event with its identity.
    let mut journal = GroupJournal::recover(StdDisk, &groups, GROUP, JOURNAL)
        .unwrap()
        .journal;
    let mut recorded = Vec::new();
    let _ = journal
        .walk(0, |_, _, record| {
            match record {
                GroupRecord::Message(event) => {
                    let Payload::Inline(bytes) = &event.payload else {
                        panic!("not inline: {:?}", event.payload);
                    };
                    recorded.push(Recorded::Message {
                        group_seq: event.group_seq,
                        incarnation: event.incarnation,
                        stream: (event.stream_id, event.session_id),
                        lane: event.lane,
                        position: event.position,
                        reserved_value: event.reserved_value,
                        payload: bytes.to_vec(),
                    });
                }
                GroupRecord::Conflated(event) => recorded.push(Recorded::Value {
                    group_seq: event.group_seq,
                    stream: (event.stream_id, event.session_id),
                    key: event.key,
                    version: event.version,
                    freshness: event.freshness,
                    value: event.value.to_vec(),
                }),
                _ => {}
            }
            true
        })
        .unwrap();
    let streams = [
        (orders, ORDERS, orders_recorded.source.incarnation),
        (fills, FILLS, fills_recorded.source.incarnation),
    ];
    let in_the_journal: Vec<Recorded> = expected
        .iter()
        .zip(1_u64..)
        .map(|(seen, group_seq)| match seen {
            Seen::Message {
                source,
                lane,
                position,
                reserved_value,
                payload,
            } => {
                let (_, stream, incarnation) =
                    streams.iter().find(|(id, ..)| id == source).unwrap();
                Recorded::Message {
                    group_seq,
                    incarnation: *incarnation,
                    stream: *stream,
                    lane: *lane,
                    position: *position,
                    reserved_value: *reserved_value,
                    payload: payload.clone(),
                }
            }
            Seen::Value {
                key,
                version,
                freshness,
                value,
                ..
            } => Recorded::Value {
                group_seq,
                stream: QUOTES,
                key: *key,
                version: *version,
                freshness: *freshness,
                value: value.clone(),
            },
        })
        .collect();
    assert_eq!(recorded, in_the_journal);
}

/// The terms of the inline limit's runs: a message one byte past
/// `MAX_INLINE` fits an eighth of them.
const LARGE_TERMS: &str = "1m";
/// The event budget (`Gateway::new`'s `max_event`, the capture path's
/// `CaptureConfig::max_event`) that records a message of `MAX_INLINE`
/// bytes with no trace extension: its record (the envelope, the block, the
/// payload and its length, the trace extension's empty length) and the
/// event's end record, 65 651 bytes. A message with a trace extension
/// needs `EXTENSION` (64) bytes more, `MESSAGE_EVENT.max_length` and the end
/// record.
const INLINE_EVENT: usize = 12
    + MESSAGE_EVENT.block_length as usize
    + 2
    + MAX_INLINE
    + 2
    + 12
    + EVENT_END.block_length as usize;
/// The smallest capture ring that takes [`INLINE_EVENT`]: a power of two
/// whose eighth holds the event with its 8-byte ring header, aligned to 8;
/// half of it is refused.
const INLINE_RING: usize = 1 << 20;

/// What a product group against `karyosd` made of a payload of exactly
/// `MAX_INLINE` bytes and one a byte longer, offered in that order.
struct InlineRun {
    /// The payloads the service was given, in order.
    given: Vec<Vec<u8>>,
    /// What each dispatch that gave one did.
    dispatched: Vec<Dispatched>,
    /// The position each was published at.
    positions: Vec<u64>,
    /// The journal's messages: `group_seq`, position, and the payload
    /// inline or the length of one recorded unavailable.
    recorded: Vec<(u64, u64, Result<Vec<u8>, u32>)>,
    /// The journal's gap markers: first and last `group_seq`, and why.
    gaps: Vec<(u64, u64, GapReason)>,
    /// The Gateway's counts at the end.
    stats: GatewayStats,
}

/// Runs a product against a real `karyosd` (terms of [`LARGE_TERMS`]): its
/// own Archive, a best effort group with an event budget of `max_event`
/// bytes and a capture ring of `ring` bytes, and a Gateway whose source
/// is the daemon's recorded stream; offers the two payloads and reads the
/// journal back. A capture ring of half of `ring` is refused first, so
/// `ring` is the smallest that takes `max_event`.
fn inline_run(name: &str, max_event: usize, ring: usize) -> InlineRun {
    let root = Root::new(name);
    let mut daemon = Daemon::start_with_terms(&root, LARGE_TERMS);

    let groups = root.join("groups");
    std::fs::create_dir_all(&groups).unwrap();
    let archive_dir = root.join("archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    let archive = ArchiveHandle::spawn(StdDisk, &archive_dir, AgentConfig::default()).unwrap();
    let start = |ring| {
        let mut start = StartGroup::new(
            GROUP,
            groups.clone(),
            JOURNAL,
            CaptureConfig::new(ring, max_event, 64),
        );
        start.new = Some(NewGroup::new(
            1,
            64,
            Capture::BestEffort,
            b"karyosd-inline-limit".to_vec(),
        ));
        start
    };
    match archive.start_group(start(ring / 2)) {
        Err(AgentError::Capture(CaptureError::Ring { max_event: refused })) => {
            assert_eq!(refused, max_event);
        }
        other => panic!("a ring of {} bytes was not refused: {other:?}", ring / 2),
    }
    let sender = archive.start_group(start(ring)).unwrap();
    let waiter = sender.waiter();

    let mut reader = daemon.attach();
    let mut writer = daemon.attach();
    let orders = reader
        .add_subscription("karyos:ipc", StreamId::new(ORDERS.0))
        .unwrap();
    let mut to_orders = writer
        .add_exclusive_publication("karyos:ipc", StreamId::new(ORDERS.0))
        .unwrap();

    let started = Instant::now();
    let clock = move || u64::try_from(started.elapsed().as_nanos()).unwrap();
    let mut gateway =
        Gateway::new(Inert, clock, sender, Capture::BestEffort, 1, max_event, 4).unwrap();
    let [orders_recorded, _] = recordings(&mut reader, &mut writer, [ORDERS, FILLS]);
    let orders = source(&mut gateway, orders, ORDERS, &orders_recorded);

    let mut service = Service(Vec::new());
    let mut positions = Vec::new();
    let mut dispatched = Vec::new();
    for payload in [vec![0x5a; MAX_INLINE], vec![0xa5; MAX_INLINE + 1]] {
        let accepted = offer(&mut writer, &mut reader, &mut to_orders, &payload, 0);
        positions.push(accepted.position());
        dispatched.push(next_delivery(
            &mut gateway,
            &mut reader,
            &mut writer,
            &mut service,
        ));
    }
    let given = service
        .0
        .iter()
        .map(|seen| match seen {
            Seen::Message {
                source, payload, ..
            } if *source == orders => payload.clone(),
            other => panic!("not a message of the stream: {other:?}"),
        })
        .collect();
    let stats = *gateway.stats();
    // A gap marker stops the durable prefix (`group::prefix`), so with one
    // there is nothing to wait for: the journal is read after the group's
    // stop, which drains its capture path and syncs it.
    if !dispatched.contains(&Dispatched::Uncaptured) {
        let start = Instant::now();
        while waiter.wait_durable(2, Duration::from_millis(20)).is_err() {
            assert!(start.elapsed() < WAIT, "the group never became durable");
            let _ = reader.poll();
            let _ = writer.poll();
        }
    }

    drop(gateway);
    drop(to_orders);
    let _ = reader.poll();
    let _ = writer.poll();
    drop((reader, writer));
    let _ = archive.stop_group(GROUP).unwrap();
    archive.shutdown().unwrap();
    daemon.stop();

    let mut journal = GroupJournal::recover(StdDisk, &groups, GROUP, JOURNAL)
        .unwrap()
        .journal;
    let mut recorded = Vec::new();
    let mut gaps = Vec::new();
    let _ = journal
        .walk(0, |_, _, record| {
            match record {
                GroupRecord::Message(event) => {
                    let payload = match &event.payload {
                        Payload::Inline(bytes) => Ok(bytes.to_vec()),
                        Payload::Unavailable { length } => Err(*length),
                        other => panic!("neither inline nor unavailable: {other:?}"),
                    };
                    recorded.push((event.group_seq, event.position, payload));
                }
                GroupRecord::Gap(gap) => gaps.push((gap.from_seq, gap.to_seq, gap.reason)),
                _ => {}
            }
            true
        })
        .unwrap();
    InlineRun {
        given,
        dispatched,
        positions,
        recorded,
        gaps,
        stats,
    }
}

/// The documented limit of a product that runs against `karyosd`
/// (karyos#1368; `product-acceptance-harness.md`, section 5): its
/// Gateway's sources name no recording, since the daemon's Archive keeps
/// them, so with an event budget of [`INLINE_EVENT`] bytes and a capture
/// ring of [`INLINE_RING`] (a smaller ring is refused) a payload of
/// exactly `MAX_INLINE` bytes is recorded inline and one a byte longer is
/// recorded unavailable, its length kept, under best effort capture. The
/// service is given both payloads whole.
#[test]
fn a_product_against_karyosd_records_payloads_inline_up_to_max_inline() {
    let run = inline_run("inline", INLINE_EVENT, INLINE_RING);
    let inline = vec![0x5a; MAX_INLINE];
    let larger = vec![0xa5; MAX_INLINE + 1];
    assert_eq!(run.given, [inline.clone(), larger]);
    assert_eq!(
        run.dispatched,
        [
            Dispatched::Event {
                group_seq: 1,
                complete: true
            },
            Dispatched::Event {
                group_seq: 2,
                complete: true
            }
        ]
    );
    // The journal: the first payload inline, whole; the second
    // unavailable, its length and position kept; neither by reference.
    assert_eq!(
        run.recorded,
        [
            (1, run.positions[0], Ok(inline)),
            (
                2,
                run.positions[1],
                Err(u32::try_from(MAX_INLINE + 1).unwrap())
            ),
        ]
    );
    assert_eq!(run.gaps, []);
    assert_eq!(run.stats, GatewayStats::default());
}

/// The other side of the limit: with an event budget a byte smaller than
/// [`INLINE_EVENT`], a payload of `MAX_INLINE` bytes is not recorded. Under
/// best effort capture the service is still given it, the dispatch says
/// `Uncaptured`, the Gateway counts it, and the journal holds a gap marker
/// for its event in place of the message; the next payload is recorded
/// as before.
#[test]
fn a_product_against_karyosd_with_a_smaller_event_budget_records_a_max_inline_payload_as_a_gap() {
    let run = inline_run("inline-short", INLINE_EVENT - 1, INLINE_RING);
    assert_eq!(
        run.given,
        [vec![0x5a; MAX_INLINE], vec![0xa5; MAX_INLINE + 1]]
    );
    assert_eq!(
        run.dispatched,
        [
            Dispatched::Uncaptured,
            Dispatched::Event {
                group_seq: 2,
                complete: true
            }
        ]
    );
    assert_eq!(run.gaps, [(1, 1, GapReason::BudgetExceeded)]);
    assert_eq!(
        run.recorded,
        [(
            2,
            run.positions[1],
            Err(u32::try_from(MAX_INLINE + 1).unwrap())
        )]
    );
    assert_eq!(
        (
            run.stats.budget_exceeded,
            run.stats.payload_unavailable,
            run.stats.uncaptured,
            run.stats.gaps
        ),
        (1, 0, 1, 1)
    );
}
