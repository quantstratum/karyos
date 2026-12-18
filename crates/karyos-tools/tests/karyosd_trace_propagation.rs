// SPDX-License-Identifier: Apache-2.0

//! Trace propagation over a real `karyosd` by a product crate on the
//! `karyos` facade alone (karyos#1463): the acceptance evidence of the
//! high-level propagation-write API. This test stands for the product's
//! own harness. It names only `karyos` paths, and nothing of the facade's
//! low-level module (owner decision D83); `tests/supported_paths.rs` of
//! this package reads this file and fails if a word of it is another
//! Karyos crate or that module's name.
//!
//! `karyosd` is a process, the binary cargo built from this tree, which
//! stands for the signed artifact of the release under test, as in
//! `tests/karyosd_product_harness.rs`, whose steps this follows. The
//! daemon imposes its one rule here too: it closes a client that stays
//! silent for its `--client-liveness-timeout`, so every wait below polls
//! the client.
//!
//! What it shows, end to end over the wire: a test publishes a traced
//! input (the write path serves the test side as much as the product), a
//! service reads the cause's context with `MessageInfo::trace`, derives
//! the child context the propagation discipline defines (the cause's
//! trace id, a fresh span id, the cause's span id as the parent) and
//! publishes the parented output, on the offer path and on the claim
//! path, and the output's reader observes exactly the extension written,
//! its parent span id equal to the causing input's span id. An untraced
//! message reads as no context, and a multi-fragment message reassembles
//! with its trace.
//!
//! Linux only: a client attaches to a driver in another process there.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use karyos::{
    Client, Context, Lane, MessageLength, MessageLimit, MessageTrace, OfferError, OfferOptions,
    RemoteClient, StreamId, TraceExtension,
};

/// The input stream and its session; the service reads it.
const INPUT: (i32, i32) = (2, 1);
/// The output stream and its session; the service publishes it.
const OUTPUT: (i32, i32) = (3, 1);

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

/// A `karyosd` process with the two streams, killed when the test ends
/// however it ends.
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
        let input = format!("{}:{}", INPUT.0, INPUT.1);
        let output = format!("{}:{}", OUTPUT.0, OUTPUT.1);
        let child = Command::new(env!("CARGO_BIN_EXE_karyosd"))
            .arg("--dir")
            .arg(&dir)
            .args(["--stream", &input])
            .args(["--stream", &output])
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
        // The system kill tool, so the harness needs no dependency: the
        // workspace's shared helper is a word this file may not carry.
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

/// An extension the tests write: nonzero ids throughout, `parent` as the
/// parent span id.
fn extension(trace_id: [u64; 2], span_id: u64, parent: u64, message_id: u64) -> TraceExtension {
    TraceExtension {
        extension_flags: 0,
        trace_id,
        span_id,
        parent_span_id: parent,
        message_id,
    }
}

/// Offers `payload` with `options` until the publication takes it,
/// polling the client meanwhile: a not-yet-connected subscriber and a
/// back pressure are the wait, anything else is the test's failure.
fn offer(
    client: &mut Client<RemoteClient>,
    publication: &mut karyos::Publication<karyos::SharedTerms>,
    payload: &[u8],
    options: OfferOptions,
) {
    let start = Instant::now();
    loop {
        match publication.offer_on_with(Lane::ZERO, payload, options) {
            Ok(_) => return,
            Err(
                refused @ (OfferError::NotConnected
                | OfferError::BackPressured
                | OfferError::AdminAction),
            ) => assert!(start.elapsed() < WAIT, "never accepted: {refused:?}"),
            Err(other) => panic!("the offer failed: {other:?}"),
        }
        let _ = client.poll();
        std::thread::yield_now();
    }
}

/// The next message of `subscription` with its decoded trace context,
/// polling the client meanwhile.
fn read(
    client: &mut Client<RemoteClient>,
    subscription: &mut karyos::Subscription<karyos::SharedTerms>,
) -> (Vec<u8>, Option<TraceExtension>) {
    let start = Instant::now();
    loop {
        let mut got = None;
        let _ = subscription.poll(
            |payload, info| got = Some((payload.to_vec(), info.trace())),
            MessageLimit::new(1),
        );
        if let Some(message) = got {
            return message;
        }
        let _ = client.poll();
        assert!(start.elapsed() < WAIT, "no message");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A product crate propagates a trace from an input it reads to the
/// output the read causes, over a real `karyosd`, with nothing but the
/// facade: the offer path and the claim path write the extension, the
/// readers decode exactly what was written, and the output's parent span
/// id is the causing input's span id.
#[test]
fn a_product_propagates_a_trace_through_karyosd_through_the_facade() {
    let root = Root::new("trace-propagation");
    let mut daemon = Daemon::start(&root);
    let mut client = daemon.attach();

    // The test's input writer, and the service: its input reader and its
    // output writer. The output's reader verifies what the wire carried.
    let mut inputs = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(INPUT.0))
        .unwrap();
    let mut input_reader = client
        .add_subscription("karyos:ipc", StreamId::new(INPUT.0))
        .unwrap();
    let mut outputs = client
        .add_exclusive_publication("karyos:ipc", StreamId::new(OUTPUT.0))
        .unwrap();
    let mut output_reader = client
        .add_subscription("karyos:ipc", StreamId::new(OUTPUT.0))
        .unwrap();

    // The traced input: the same write path a product uses serves the
    // test that produces its traced inputs.
    let cause = extension([0xaaaa_0001, 0xbbbb_0001], 111, 0, 1);
    let cause_trace = MessageTrace::try_new(cause).unwrap();
    let options = OfferOptions::new().with_trace(cause_trace);
    offer(&mut client, &mut inputs, b"order", options);
    let (payload, read_cause) = read(&mut client, &mut input_reader);
    assert_eq!(payload, b"order");
    assert_eq!(read_cause, Some(cause), "the input's context, exactly");

    // The service's propagation discipline: the output carries the
    // cause's trace id, a fresh span id, the cause's span id as its
    // parent, and the output logical message's own id.
    let child = extension(cause.trace_id, 222, cause.span_id, 2);
    let child_trace = MessageTrace::try_new(child).unwrap();
    offer(
        &mut client,
        &mut outputs,
        b"fill",
        OfferOptions::new().with_trace(child_trace),
    );
    let (payload, read_child) = read(&mut client, &mut output_reader);
    assert_eq!(payload, b"fill");
    assert_eq!(
        read_child.map(|extension| extension.parent_span_id),
        Some(cause.span_id),
        "the output's parent is the causing input's span"
    );
    assert_eq!(read_child, Some(child), "the output's context, exactly");

    // The claim path writes the same extension in the frame it reserves.
    let claimed = extension([0xaaaa_0002, 0xbbbb_0002], 333, 0, 2);
    let claimed_trace = MessageTrace::try_new(claimed).unwrap();
    let start = Instant::now();
    let mut claim = loop {
        match inputs.try_claim_on_with(
            Lane::ZERO,
            MessageLength::try_new(7).unwrap(),
            OfferOptions::new().with_trace(claimed_trace),
        ) {
            Ok(claim) => break claim,
            Err(
                refused @ (OfferError::NotConnected
                | OfferError::BackPressured
                | OfferError::AdminAction),
            ) => assert!(start.elapsed() < WAIT, "never claimed: {refused:?}"),
            Err(other) => panic!("the claim failed: {other:?}"),
        }
        let _ = client.poll();
        std::thread::yield_now();
    };
    claim.payload().copy_from_slice(b"order 2");
    claim.commit().unwrap();
    let (payload, read_claimed) = read(&mut client, &mut input_reader);
    assert_eq!(payload, b"order 2");
    assert_eq!(read_claimed, Some(claimed), "the claim's context, exactly");

    // An untraced message reads as no context: the propagation boundary
    // is the writer's choice, message by message.
    offer(&mut client, &mut inputs, b"plain", OfferOptions::new());
    let (payload, none) = read(&mut client, &mut input_reader);
    assert_eq!(payload, b"plain");
    assert_eq!(none, None);

    // A message of several fragments reassembles whole, with its trace.
    let fragmented = extension([0xaaaa_0003, 0xbbbb_0003], 444, 0, 3);
    let fragmented_trace = MessageTrace::try_new(fragmented).unwrap();
    let large = vec![7u8; 5000];
    offer(
        &mut client,
        &mut inputs,
        &large,
        OfferOptions::new().with_trace(fragmented_trace),
    );
    let (payload, read_fragmented) = read(&mut client, &mut input_reader);
    assert_eq!(payload, large);
    assert_eq!(
        read_fragmented,
        Some(fragmented),
        "the fragmented message's context, exactly"
    );

    drop(input_reader);
    drop(output_reader);
    drop(inputs);
    drop(outputs);
    drop(client);
    daemon.stop();
}
