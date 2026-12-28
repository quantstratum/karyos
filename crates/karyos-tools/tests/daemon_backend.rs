// SPDX-License-Identifier: Apache-2.0

//! The daemon over a network backend of the caller (ADR-0145 rule 11,
//! karyos#1566), with public items only: sockets behind a type of its own,
//! which is not `Send` and counts what it holds.

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use karyos_driver::net::DefaultBackend;
use karyos_io::backend::driver::{
    Backend, BackendCounter, ContractVersion, EndpointRequest, Progress, RxBack, Seats, TxBack,
};
use karyos_io::backend::{InstanceId, OpenError, TxReport};
use karyos_tools::args::{self, Command, Options};
use karyos_tools::config::{IoBackend, IoSchema, TableError};
use karyos_tools::daemon::{Daemon, StartError};

/// What a test sees of an [`Own`] that the daemon has.
#[derive(Debug, Default)]
struct Seen {
    opened: AtomicUsize,
    /// Endpoints not dropped yet.
    live: AtomicUsize,
    polls: AtomicUsize,
    /// Tells the backend that nothing is left to serve.
    end: AtomicBool,
    /// The backend is dropped, after its endpoints.
    dropped: AtomicBool,
}

struct Own {
    sockets: DefaultBackend,
    seen: Arc<Seen>,
    not_send: PhantomData<Rc<()>>,
}

impl Own {
    fn new() -> (Self, Arc<Seen>) {
        let seen = Arc::<Seen>::default();
        let own = Self {
            sockets: DefaultBackend::default(),
            seen: Arc::clone(&seen),
            not_send: PhantomData,
        };
        (own, seen)
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        let closed = self.seen.live.load(Ordering::SeqCst) == 0;
        self.seen.dropped.store(closed, Ordering::SeqCst);
    }
}

struct Held {
    held: <DefaultBackend as Backend>::Endpoint,
    seen: Arc<Seen>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.seen.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn seats(seats: Seats<DefaultBackend>) -> Seats<Own> {
    Seats {
        tx: seats.tx,
        rx: seats.rx,
        capabilities: seats.capabilities,
    }
}

impl Backend for Own {
    const CONTRACT: ContractVersion = DefaultBackend::CONTRACT;

    type Endpoint = Held;
    type TxSeat = <DefaultBackend as Backend>::TxSeat;
    type RxSeat = <DefaultBackend as Backend>::RxSeat;

    fn open(
        &mut self,
        request: &EndpointRequest,
        instance: InstanceId,
    ) -> Result<(Held, Seats<Self>), OpenError> {
        let (held, made) = self.sockets.open(request, instance)?;
        self.seen.opened.fetch_add(1, Ordering::SeqCst);
        self.seen.live.fetch_add(1, Ordering::SeqCst);
        let seen = Arc::clone(&self.seen);
        Ok((Held { held, seen }, seats(made)))
    }

    fn join(
        &mut self,
        endpoint: &mut Held,
        tx: TxBack<Self>,
        rx: RxBack<Self>,
    ) -> Result<(), OpenError> {
        self.sockets.join(&mut endpoint.held, tx, rx)
    }

    fn reset(&mut self, endpoint: &mut Held, report: &mut TxReport) -> Result<Progress, OpenError> {
        self.sockets.reset(&mut endpoint.held, report)
    }

    fn reopen(
        &mut self,
        endpoint: &mut Held,
        request: &EndpointRequest,
    ) -> Result<Seats<Self>, OpenError> {
        self.sockets.reopen(&mut endpoint.held, request).map(seats)
    }

    fn retire(
        &mut self,
        endpoint: &mut Held,
        report: &mut TxReport,
    ) -> Result<Progress, OpenError> {
        self.sockets.retire(&mut endpoint.held, report)
    }

    fn poll(&mut self, _now: u64) -> bool {
        self.seen.polls.fetch_add(1, Ordering::SeqCst);
        !self.seen.end.load(Ordering::SeqCst)
    }

    fn supports_managed_guards(&self) -> bool {
        self.sockets.supports_managed_guards()
    }

    fn backend_counters(&self) -> Vec<BackendCounter> {
        // The second is a name of the driver's too.
        vec![
            BackendCounter::event("endpoints opened"),
            BackendCounter::gauge("counters unavailable"),
        ]
    }

    fn read_backend_counters(&mut self, values: &mut [u64]) {
        let seen = [&self.seen.opened, &self.seen.live];
        for (value, seen) in values.iter_mut().zip(seen) {
            *value = u64::try_from(seen.load(Ordering::SeqCst)).unwrap();
        }
    }
}

/// The name of [`Own`] in a configuration.
struct OwnTable;

impl IoBackend for OwnTable {
    const NAME: &'static str = "own";
    type Table = ();

    fn validate((): &()) -> Result<(), TableError> {
        Ok(())
    }

    fn capabilities() -> &'static [&'static str] {
        &[]
    }
}

/// The options of `args`, for a binary that has [`Own`] too.
fn options(args: &[&str]) -> Options {
    let mut schema = IoSchema::core();
    schema.register::<OwnTable>().unwrap();
    match args::parse_with(args.iter().map(Into::into), &schema).unwrap() {
        Command::Run(options) => *options,
        other => panic!("{other:?}"),
    }
}

/// Options that name another backend do not run over sockets in silence.
#[test]
fn a_start_over_sockets_refuses_the_name_of_another_backend() {
    let options = options(&[
        "--dir",
        "/nowhere",
        "--network",
        "on",
        "--io-backend",
        "own",
    ]);
    let refused = Daemon::start(&options).unwrap_err();
    assert_eq!(refused, StartError::Backend { name: "own".into() });
    let text = refused.to_string();
    assert!(
        text.contains("\"own\"") && text.contains("\"sockets\""),
        "{text}"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_a_start_drops_the_backend() {
    let (own, seen) = Own::new();
    let options = options(&["--dir", "/nowhere", "--network", "on"]);
    let refused = Daemon::start_with(&options, own).unwrap_err();
    assert_eq!(refused, StartError::Unsupported);
    assert!(seen.dropped.load(Ordering::SeqCst));
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::net::UdpSocket;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use karyos_client::ipc::RemoteClient;
    use karyos_client::{Client, Context, MessageLimit, OfferError, StreamId};
    use karyos_driver::DriverError;
    use karyos_tools::daemon::{EXIT_CLEAN, EXIT_TERMINAL};
    use tracing_subscriber::util::SubscriberInitExt as _;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(30);

    /// A directory of one test, removed with it.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let name = format!("karyosd-own-{}-{name}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("archive")).unwrap();
            Self(dir)
        }

        /// The options of a daemon here that names [`Own`], with `extra`.
        fn options(&self, archive: bool, extra: &[&str]) -> Options {
            let (ipc, files) = (self.0.join("ipc"), self.0.join("archive"));
            let mut args = vec!["--dir", ipc.to_str().unwrap()];
            args.extend(["--network", "on", "--io-backend", "own"]);
            args.extend(["--stream", "2:1", "--shutdown-linger", "10s"]);
            if archive {
                args.extend(["--archive", files.to_str().unwrap()]);
                args.extend(["--archive-control", "100,101", "--term-length", "64k"]);
                args.extend(["--archive-anchor-interval", "3600s"]);
                args.extend(["--archive-seal-interval", "100ms"]);
            }
            args.extend(extra);
            options(&args)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What a daemon logs, line by line.
    #[derive(Clone)]
    struct Log {
        lines: Arc<Mutex<Vec<String>>>,
        /// The backend that ends as soon as the stop is logged.
        ends: Option<Arc<Seen>>,
    }

    impl Write for Log {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            let text = String::from_utf8_lossy(line).into_owned();
            if let Some(seen) = &self.ends
                && text.contains("shutdown requested")
            {
                seen.end.store(true, Ordering::SeqCst);
            }
            self.lines.lock().unwrap().push(text);
            Ok(line.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A daemon over [`Own`] on a thread of its own, which also builds the
    /// backend.
    struct Running {
        thread: std::thread::JoinHandle<u8>,
        seen: Arc<Seen>,
        stop: Arc<AtomicBool>,
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl Running {
        fn start(options: Options) -> Self {
            Self::start_and_end(options, false)
        }

        /// With `at_stop` the backend ends once the daemon has begun to stop.
        fn start_and_end(options: Options, at_stop: bool) -> Self {
            let stop = Arc::<AtomicBool>::default();
            let stopped = Arc::clone(&stop);
            let lines = Arc::<Mutex<Vec<String>>>::default();
            let logged = Arc::clone(&lines);
            let (sent, seen) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let (own, seen) = Own::new();
                sent.send(Arc::clone(&seen)).unwrap();
                let log = Log {
                    lines: logged,
                    ends: at_stop.then_some(seen),
                };
                let _log = tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .finish()
                    .set_default();
                Daemon::start_with(&options, own)
                    .unwrap()
                    .run(&stopped)
                    .code()
            });
            Self {
                thread,
                seen: seen.recv_timeout(LIMIT).unwrap(),
                stop,
                lines,
            }
        }

        /// The exit code. The backend has ended before the daemon returned it.
        fn code(self) -> u8 {
            let code = self.thread.join().unwrap();
            assert!(self.seen.dropped.load(Ordering::SeqCst));
            code
        }
    }

    fn connect(dir: &Path) -> Client<RemoteClient> {
        let began = Instant::now();
        loop {
            let context = Context::builder()
                .dir(dir)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            match Client::connect(context) {
                Ok(client) => return client,
                Err(error) => assert!(began.elapsed() < LIMIT, "{error}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn free_port() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    }

    /// Messages between two endpoints of the daemon of `client`.
    fn exchange(client: &mut Client<RemoteClient>) {
        let uri = format!("karyos:udp?endpoint=127.0.0.1:{}", free_port());
        let stream = StreamId::new(7);
        let mut reading = client.add_subscription(&uri, stream).unwrap();
        let uri = format!("{uri}|interface=127.0.0.1");
        let mut publication = client.add_exclusive_publication(&uri, stream).unwrap();
        let began = Instant::now();
        let mut seen = 0;
        while seen < 16 {
            assert!(began.elapsed() < LIMIT, "{seen}");
            let _ = client.poll();
            if reading.image_count() > 0 {
                match publication.offer(b"over a backend of the caller") {
                    Ok(_)
                    | Err(
                        OfferError::BackPressured
                        | OfferError::AdminAction
                        | OfferError::NotConnected,
                    ) => {}
                    Err(error) => panic!("{error}"),
                }
            }
            let _ = reading
                .poll(|_, _| seen += 1, MessageLimit::new(16))
                .unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Alone and with an Archive: the daemon serves a client over the backend,
    /// whose name [`Daemon::start`] refuses, and a stop closes it.
    #[test]
    fn a_daemon_serves_over_a_backend_of_the_caller() {
        for archive in [false, true] {
            let dir = Dir::new(&format!("serves-{archive}"));
            let options = dir.options(archive, &[]);
            let refused = Daemon::start(&options).unwrap_err();
            assert_eq!(refused, StartError::Backend { name: "own".into() });
            let running = Running::start(options);
            let mut client = connect(&dir.0.join("ipc"));
            exchange(&mut client);
            drop(client);
            assert!(running.seen.opened.load(Ordering::SeqCst) >= 2, "{archive}");
            assert!(running.seen.polls.load(Ordering::SeqCst) > 0, "{archive}");
            running.stop.store(true, Ordering::Release);
            assert_eq!(running.code(), EXIT_CLEAN, "{archive}");
        }
    }

    /// R-CORE-5: `karyos-stat` and the agent's exposition show what the backend
    /// of a daemon counts, under its names and apart from the driver's.
    #[test]
    fn the_tools_show_the_counters_of_the_backend() {
        let dir = Dir::new("counters");
        let running = Running::start(dir.options(false, &[]));
        let ipc = dir.0.join("ipc");
        let mut client = connect(&ipc);
        exchange(&mut client);
        let opened = running.seen.opened.load(Ordering::SeqCst);
        let live = running.seen.live.load(Ordering::SeqCst);
        assert!(opened >= 2 && live >= 2, "{opened} {live}");
        // The conductor reads every 10 ms: the last open may not be there yet.
        let until = |shown: &mut dyn FnMut() -> (String, bool)| {
            let began = Instant::now();
            loop {
                let (text, all) = shown();
                if all {
                    return text;
                }
                assert!(began.elapsed() < LIMIT, "{text}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        let tool = karyos_client::tool::attach_tool(&ipc, Duration::from_secs(5)).unwrap();
        let expected = format!(
            "backend counters:\n    {:<40} {opened}\n    {:<40} {live}\nstreams:\n",
            "endpoints opened", "counters unavailable"
        );
        let text = until(&mut || {
            let now = karyos_sys::host_clock::host_monotonic_ns();
            let text = karyos_tools::stat::report(tool.counters(), tool.client_counters(), now);
            let all = text.contains(&expected);
            (text, all)
        });
        let own = format!("    {:<40} 0\n", "counters unavailable");
        assert!(text.contains(&own), "{text}");

        let config = karyos_agent::AgentConfig::new(vec![ipc.clone()]);
        let mut agent =
            karyos_agent::Agent::new(config.with_attach_timeout(Duration::from_secs(5)));
        let labels = |name: &str| format!("{{driver=\"{}\",name=\"{name}\"}}", ipc.display());
        let expected = [
            format!(
                "karyos_backend_events_total{} {opened}\n",
                labels("endpoints opened")
            ),
            format!(
                "karyos_backend_gauge{} {live}\n",
                labels("counters unavailable")
            ),
        ];
        let _ = until(&mut || {
            agent.refresh();
            let text = karyos_agent::exporter::render(&agent.view());
            let all = expected.iter().all(|line| text.contains(line));
            (text, all)
        });

        drop((client, tool, agent));
        running.stop.store(true, Ordering::Release);
        assert_eq!(running.code(), EXIT_CLEAN);
    }

    /// A backend with nothing left to serve ends the daemon, which nobody asked
    /// to stop.
    #[test]
    fn a_backend_that_ends_stops_the_daemon() {
        for archive in [false, true] {
            let dir = Dir::new(&format!("ends-{archive}"));
            let running = Running::start(dir.options(archive, &[]));
            let mut client = connect(&dir.0.join("ipc"));
            exchange(&mut client);
            running.seen.end.store(true, Ordering::SeqCst);
            assert_eq!(running.code(), EXIT_TERMINAL, "{archive}");
        }
    }

    /// A backend that ends while the Archive stops its recordings still makes
    /// the exit code, and the log says why.
    #[test]
    fn a_backend_that_ends_during_a_stop_is_in_the_log() {
        let dir = Dir::new("ends-in-stop");
        let options = dir.options(true, &["--record", "2:1"]);
        let running = Running::start_and_end(options, true);
        let mut client = connect(&dir.0.join("ipc"));
        exchange(&mut client);
        drop(client);
        let lines = Arc::clone(&running.lines);
        running.stop.store(true, Ordering::Release);
        assert_eq!(running.code(), EXIT_TERMINAL);
        let lines = lines.lock().unwrap();
        let at = |text: &str| {
            let found: Vec<_> = (0..lines.len())
                .filter(|&line| lines[line].contains(text))
                .collect();
            assert_eq!(found.len(), 1, "{text}: {lines:?}");
            found[0]
        };
        let ended = at(&DriverError::BackendEnded.to_string());
        assert!(at("shutdown requested") < ended, "{lines:?}");
        assert!(ended < at("archive stopped"), "{lines:?}");
    }

    /// A refused start drops the backend, and its endpoints before it, before
    /// the error returns: without a network, with a stream that is refused,
    /// past the deadline, and with an endpoint already open.
    #[test]
    fn a_refused_start_closes_the_backend() {
        let refused = |options: &Options, opened| {
            let (own, seen) = Own::new();
            let error = Daemon::start_with(options, own).unwrap_err();
            assert!(seen.dropped.load(Ordering::SeqCst), "{error}");
            assert_eq!(seen.opened.load(Ordering::SeqCst), opened, "{error}");
            error
        };
        let dir = Dir::new("refused");

        let mut options = dir.options(false, &[]);
        options.driver.network = None;
        let error = refused(&options, 0);
        assert_eq!(
            error,
            StartError::Driver(DriverError::BackendWithoutNetwork)
        );

        let mut options = dir.options(false, &[]);
        options.streams.push(options.streams[0]);
        let error = refused(&options, 0);
        assert!(matches!(error, StartError::Stream { .. }), "{error}");

        for archive in [false, true] {
            let mut options = dir.options(archive, &[]);
            options.driver.startup_timeout = 1;
            let error = refused(&options, 0);
            assert!(
                matches!(error, StartError::StartupDeadline { .. }),
                "{error}"
            );
        }

        // No host has the address of the second replica (RFC 5737).
        let one = format!("1,127.0.0.1,127.0.0.1:{},900", free_port());
        let location = "11".repeat(32);
        let options = dir.options(
            true,
            &[
                "--replication-trusted-network",
                "--archive-copy-location",
                &location,
                "--replica",
                &one,
                "--replica",
                "2,127.0.0.1,192.0.2.1:4001,901",
            ],
        );
        let error = refused(&options, 1);
        assert!(matches!(error, StartError::Archive(_)), "{error}");
    }
}
