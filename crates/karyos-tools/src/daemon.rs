// SPDX-License-Identifier: Apache-2.0

//! The `karyosd` daemon: one dedicated driver in IPC mode (SPEC.md §3;
//! `quantstratum-docs: karyos/design/observability-and-tools.md`,
//! Binaries).
//!
//! [`Daemon::start`] builds an `EmbeddedDriver::with_ipc` from the parsed
//! [`Options`] and configures the streams they name. [`Daemon::start_with`]
//! does the same over a network backend that the binary built.
//! [`Daemon::run`] loops
//! on `do_work` with a [`crate::idle::BackoffIdle`] strategy until the stop flag is set
//! (by `SIGTERM` or `SIGINT` in the binary). It then stops admitting
//! clients, removes every stream (which seals it and marks it retiring,
//! `quantstratum-docs: karyos/design/stream-lifecycle.md`), and keeps
//! running duty cycles for up to the shutdown linger while clients leave
//! and retired streams are freed. The result is [`Shutdown::Clean`] once
//! every client has left and every stream is freed, and
//! [`Shutdown::Lingering`] when the linger ends first. A second signal
//! during the linger changes nothing. A driver that enters its terminal
//! state (`quantstratum-docs: karyos/design/client-commands.md`) serves
//! nothing more, so the daemon then stops at once with
//! [`Shutdown::Terminal`], logged as an error, whether or not a stop was
//! requested, so that a supervisor sees the failure.
//!
//! The driver closes its network after [`Daemon::run`] has returned its result,
//! when the daemon is dropped. That is not part of the shutdown linger: it
//! waits for the network backend to finish its endpoints
//! (`EmbeddedDriver::close_network`), which sockets do at once.
//!
//! The admission socket is served from the moment it exists (karyos#1356).
//! The Archive's start waits for its agent, which makes its files durable,
//! for as long as the disk takes; the thread that owns the driver runs duty
//! cycles meanwhile. A readiness probe therefore reads `starting` until the
//! start is declared complete (R-CORE-35; `quantstratum-docs:
//! karyos/design/ipc-admission-server.md`, "Readiness"). A client's
//! `Hello` is held until then, unanswered: the daemon asks its driver for
//! that (`EmbeddedDriver::hold_hellos_until_startup_complete`), so that
//! its readiness and its admission agree and no client exchanges a
//! message on a stream before its boot recording has joined. The client
//! waits within its own attach timeout and is admitted by the first cycle
//! after the start, as it was when the socket was not served.
//!
//! A start that is not complete at the startup deadline
//! (`--startup-timeout`, 30 s by default) is a failed start (karyos#1355,
//! owner decision D82), and it fails at the deadline: the thread that
//! owns the driver sees the deadline pass in the duty cycles it runs
//! while the Archive starts, and [`Daemon::start`] returns
//! [`StartError::StartupDeadline`] then, without waiting for the
//! Archive's start, which may never end. The driver goes with it, so a
//! held `Hello` is closed unanswered and no client is admitted; `karyosd`
//! prints the error and exits with [`EXIT_STARTUP`] without logging its
//! start line. Its exit ends the Archive's start where it is: to the
//! Archive's files that is a crash during the start, with what a crash
//! there leaves. One such state is a recording the start had stopped in
//! the catalog and not yet chained in the integrity journal: the next
//! start chains every catalog record its journal does not hold, except
//! those of a recording the journal contradicts, which it leaves and
//! reports as an error at every start, and `karyosd` then logs one
//! warning with the count of those it chained (karyos#1365;
//! `crate::daemon_archive`). An operator's signer program
//! (`--archive-signer`) is asked only once the Archive's agent has
//! started, so one can be running at that exit only when the deadline
//! falls between the agent's report and the next duty cycle here; the
//! exit does not end it (`crate::archive_signer`, its tests). A start
//! with no Archive has nothing to wait for and is checked when it ends.
//!
//! One part of the Archive's start has a bound of its own inside this
//! deadline: the sealing of the tails that earlier runs left unsealed
//! stops when the agent's start has run for half of `--startup-timeout`
//! (past it by at most one range and, at the first range of a write
//! longer than a range, one read of that write), the start goes on, and
//! `karyosd` logs what is left for the next start (karyos#1420;
//! `crate::args::recovery_seal_budget`, which `parse` sets in the
//! Archive's options). Nothing else of the Archive's start has such a
//! bound, so a start can still miss the deadline elsewhere.
//!
//! With the network on, it logs each network endpoint's capabilities when
//! the endpoint first appears and at each new capability epoch (M3b;
//! [`crate::capability_log`]), from its own CnC, checked at most every
//! [`CAPABILITY_CHECK`].
//!
//! The daemon only emits `tracing` events; installing a subscriber is the
//! binary's job.

use std::fmt;
#[cfg(target_os = "linux")]
use std::ops::ControlFlow;
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::time::Instant;

use karyos_driver::net::DefaultBackend;
#[cfg(target_os = "linux")]
use karyos_driver::{
    DriverConfig, EmbeddedDriver, FailedReason, IpcConfig, Readiness, StreamHandle, StreamState,
    SystemClock,
};
use karyos_driver::{DriverError, LossPolicy, StreamConfig};
use karyos_io::backend::driver::Backend;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode};
use karyos_sys::sizing::TermLength;
use karyos_sys::term::TermId;
#[cfg(target_os = "linux")]
use karyos_sys::term_bytes::SharedTerms;

#[cfg(target_os = "linux")]
use crate::args::AdmissionOptions;
use crate::args::{ConflationOption, GuardOption, Options, StreamOption, TermOptions};
use crate::idle::BackoffIdle;

/// How often, at most, the daemon looks for endpoints to log.
pub const CAPABILITY_CHECK: std::time::Duration = std::time::Duration::from_millis(250);

/// Exit status after an orderly shutdown with every client gone.
pub const EXIT_CLEAN: u8 = 0;
/// Exit status of a configuration or startup error.
pub const EXIT_STARTUP: u8 = 2;
/// Exit status when the shutdown linger ended first: clients were still
/// attached or a stream was not yet freed.
pub const EXIT_LINGERED: u8 = 3;
/// Exit status when the driver entered its terminal state.
pub const EXIT_TERMINAL: u8 = 4;

/// A startup failure; its display is the single line `karyosd` prints
/// before exiting with [`EXIT_STARTUP`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// IPC mode, and so the daemon, exists only on Linux.
    Unsupported,
    /// The options name another I/O backend than the one that
    /// [`Daemon::start`] runs.
    Backend {
        /// The backend that the options name (`[io] backend`,
        /// `--io-backend`).
        name: String,
    },
    /// The term settings are invalid.
    InvalidTerms,
    /// The driver refused its configuration or could not create its
    /// socket or regions.
    Driver(DriverError),
    /// The driver's socket path, `--dir` and the socket's name after it,
    /// is longer than a Unix socket address holds (karyos#1421).
    SocketPath {
        /// The socket's path.
        path: std::path::PathBuf,
        /// Its length, in bytes.
        length: usize,
        /// The most a socket address holds.
        limit: usize,
    },
    /// A configured stream was refused.
    Stream {
        /// The stream as given.
        stream: StreamOption,
        /// Why it was refused.
        error: DriverError,
    },
    /// A configured stream's lanes were refused: a count that is not from
    /// 1 to the lanes a stream can have, or a stream of several lanes that
    /// a conflation table, a guard or a recording names, each of which is
    /// configured for a stream of one lane only (karyos#1433). The command
    /// line refuses both when it is read; this is what options built in
    /// code meet, at the start and in the sizing report alike.
    Lanes {
        /// The stream as given.
        stream: StreamOption,
        /// What its lanes need.
        reason: &'static str,
    },
    /// A `--conflation` table's capacity does not fit this platform's
    /// sizes.
    Conflation {
        /// The table as given.
        table: ConflationOption,
    },
    /// A `--guard` was refused: its guard could not be added, or the
    /// stream could not be guarded (a concurrent stream, or messages that
    /// do not fit half a term).
    Guard {
        /// The guard as given, boxed: with its rate it would make every
        /// start's error large.
        guard: Box<GuardOption>,
        /// Why it was refused.
        error: DriverError,
    },
    /// The Archive did not start (`--archive`).
    #[cfg(target_os = "linux")]
    Archive(crate::daemon_archive::ArchiveStartError),
    /// No sizing report could be made (`--sizing-report`).
    #[cfg(target_os = "linux")]
    Sizing(karyos_driver::sizing::SizingError),
    /// The start was not complete at the startup deadline
    /// (`--startup-timeout`; R-CORE-35, karyos#1355): the driver reports
    /// failed for good, so the daemon does not serve.
    StartupDeadline {
        /// How long the start had taken when the daemon found the
        /// deadline missed, in ns on the driver's clock.
        elapsed: u64,
        /// The deadline, in ns.
        timeout: u64,
        /// The last error of the duty cycles run while the Archive
        /// started, which may be why the start was slow (karyos#1356).
        cycle_error: Option<DriverError>,
        /// The step of the Archive's start under way when the deadline
        /// passed (karyos#1422); `None` when the start was past it.
        during: Option<String>,
    },
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => write!(f, "IPC mode needs Linux"),
            Self::Backend { name } => write!(
                f,
                "io backend {name:?} is configured, but this start runs {:?}",
                crate::config::DEFAULT_BACKEND
            ),
            Self::InvalidTerms => write!(f, "invalid term settings"),
            Self::Driver(error) => write!(f, "driver start failed: {error}"),
            Self::SocketPath {
                path,
                length,
                limit,
            } => write!(
                f,
                "driver start failed: the socket path {} is {length} bytes long and a Unix socket address holds {limit}; give --dir a shorter directory",
                path.display()
            ),
            Self::Stream { stream, error } => write!(
                f,
                "stream {}:{} refused: {error}",
                stream.stream_id, stream.session_id
            ),
            Self::Lanes { stream, reason } => write!(
                f,
                "stream {}:{} of {} lanes refused: {reason}",
                stream.stream_id, stream.session_id, stream.lanes
            ),
            Self::Conflation { table } => write!(
                f,
                "conflation table of stream {}:{} too large",
                table.stream_id, table.session_id
            ),
            Self::Guard { guard, error } => write!(
                f,
                "guard {:?} of stream {}:{} refused: {error}",
                guard.name, guard.stream_id, guard.session_id
            ),
            #[cfg(target_os = "linux")]
            Self::Archive(error) => write!(f, "{error}"),
            #[cfg(target_os = "linux")]
            Self::Sizing(error) => write!(f, "sizing report: {error}"),
            Self::StartupDeadline {
                elapsed,
                timeout,
                cycle_error,
                during,
            } => {
                write!(
                    f,
                    "startup deadline missed: the start was not complete after {:?}, past --startup-timeout {:?}",
                    std::time::Duration::from_nanos(*elapsed),
                    std::time::Duration::from_nanos(*timeout)
                )?;
                if let Some(during) = during {
                    write!(f, ", during {during}")?;
                }
                // On the same line: a startup error is one line.
                match cycle_error {
                    Some(error) => write!(f, "; duty cycle error during the start: {error}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for StartError {}

/// How the daemon ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    /// Every client left and every stream was freed within the linger.
    Clean,
    /// The linger ended first.
    Lingering {
        /// Clients still admitted.
        clients: usize,
        /// Streams not yet freed.
        streams: usize,
    },
    /// The driver entered its terminal state.
    Terminal,
}

impl Shutdown {
    /// The process exit status: [`EXIT_CLEAN`], [`EXIT_LINGERED`] or
    /// [`EXIT_TERMINAL`].
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Clean => EXIT_CLEAN,
            Self::Lingering { .. } => EXIT_LINGERED,
            Self::Terminal => EXIT_TERMINAL,
        }
    }
}

/// The sizing report of `options` (R-CORE-34, `karyosd --sizing-report`):
/// the driver configuration, the declared streams and, with `--archive`,
/// its two control streams, built as [`Daemon::start`] builds them, with
/// nothing created. Replay targets are excluded, as the report says.
///
/// # Errors
///
/// [`StartError::Unsupported`] off Linux; the stream errors of
/// [`Daemon::start`]; `StartError::Sizing` (Linux) for a configuration the report
/// refuses.
pub fn sizing_report(options: &Options) -> Result<String, StartError> {
    #[cfg(target_os = "linux")]
    {
        let mut streams: Vec<StreamConfig> = declared_streams(options)?
            .into_iter()
            // A stream of several lanes is as many streams of its
            // configuration, each naming its lane.
            .flat_map(|(stream, config)| {
                (0..stream.lanes).filter_map(move |lane| {
                    let mut config = config;
                    config.buffer.lane = Lane::try_new(lane).ok()?;
                    Some(config)
                })
            })
            .collect();
        if let Some(archive) = &options.archive {
            streams.extend(
                crate::daemon_archive::control_configs(&options.terms, archive)
                    .map_err(StartError::Archive)?,
            );
        }
        karyos_driver::sizing::report(&options.driver, &streams, karyos_sys::ipc::page_size())
            .map(|report| report.to_string())
            .map_err(StartError::Sizing)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = options;
        Err(StartError::Unsupported)
    }
}

/// The streams `--stream` declares, with their conflation tables, as
/// [`Daemon::start`] adds them and the sizing report counts them.
///
/// # Errors
///
/// As [`lanes_of`], [`stream_config`] and [`conflation_of`].
#[cfg(target_os = "linux")]
fn declared_streams(options: &Options) -> Result<Vec<(StreamOption, StreamConfig)>, StartError> {
    options
        .streams
        .iter()
        .map(|stream| {
            lanes_of(options, *stream)?;
            let mut config = stream_config(&options.terms, *stream)?;
            config.conflation = conflation_of(options, *stream)?;
            Ok((*stream, config))
        })
        .collect()
}

/// Checks the lanes of `stream` where every path that declares the
/// streams passes: the start and the sizing report, for options the
/// command line read and for options built in code, which its checks
/// never saw. Without it a count of 0 was counted as no stream by the
/// report and started as one lane, and a count above the maximum was
/// truncated by the report and refused by the start.
///
/// # Errors
///
/// Returns [`StartError::Lanes`] for a count that is not from 1 to
/// [`Lane::COUNT`], and for a stream of several lanes that a conflation
/// table, a guard or a recording names.
#[cfg(target_os = "linux")]
fn lanes_of(options: &Options, stream: StreamOption) -> Result<(), StartError> {
    let refused = |reason| Err(StartError::Lanes { stream, reason });
    if stream.lanes == 0 || stream.lanes > Lane::COUNT {
        return refused("a stream has 1 to 4 lanes");
    }
    if stream.lanes == 1 {
        return Ok(());
    }
    let named = |stream_id: i32, session_id: i32| {
        (stream_id, session_id) == (stream.stream_id, stream.session_id)
    };
    if options
        .conflations
        .iter()
        .any(|table| named(table.stream_id, table.session_id))
    {
        return refused("a conflation table needs a stream of one lane");
    }
    if options
        .guards
        .iter()
        .any(|guard| named(guard.stream_id, guard.session_id))
    {
        return refused("a guard needs a stream of one lane");
    }
    if options
        .archive
        .iter()
        .flat_map(|archive| archive.records.iter())
        .any(|record| named(record.stream_id, record.session_id))
    {
        return refused("a recording needs a stream of one lane");
    }
    Ok(())
}

/// The configuration of a stream started from `terms`: exclusive
/// publication, lane 0, initial term id 0, publications refused while no
/// subscriber is attached unless `stream` allows them, and the `Hold`
/// loss policy.
///
/// # Errors
///
/// Returns [`StartError::InvalidTerms`] for a term length that is not a
/// power of two from 64 KiB to 1 GiB. The driver checks the rest when the
/// stream is added.
pub fn stream_config(
    terms: &TermOptions,
    stream: StreamOption,
) -> Result<StreamConfig, StartError> {
    let term_length =
        TermLength::try_new(terms.term_length).map_err(|_| StartError::InvalidTerms)?;
    Ok(StreamConfig {
        buffer: LogBufferConfig {
            term_length,
            spare_slots: terms.spare_slots,
            max_subscribers: terms.max_subscribers,
            mtu: terms.mtu,
            max_reserved: terms
                .max_reserved
                .unwrap_or_else(|| term_length.max_reserved_limit()),
            initial_term_id: TermId::new(0),
            lane: Lane::ZERO,
            session_id: stream.session_id,
            stream_id: stream.stream_id,
            publication: PublicationMode::Exclusive,
            claim_deadline: terms.claim_deadline,
            schedule_capacity: 0,
        },
        allow_unconnected: stream.allow_unconnected,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    })
}

/// The conflation table `--conflation` gives `stream`, if any.
///
/// # Errors
///
/// [`StartError::Conflation`] for a capacity past this platform's `usize`.
pub fn conflation_of(
    options: &Options,
    stream: StreamOption,
) -> Result<Option<karyos_sys::conflation::ConflationConfig>, StartError> {
    let Some(table) = options
        .conflations
        .iter()
        .find(|table| (table.stream_id, table.session_id) == (stream.stream_id, stream.session_id))
    else {
        return Ok(None);
    };
    let too_large = |_| StartError::Conflation { table: *table };
    Ok(Some(karyos_sys::conflation::ConflationConfig {
        keys: table.keys,
        value_capacity: usize::try_from(table.value_capacity).map_err(too_large)?,
        journal_capacity: usize::try_from(table.journal_capacity).map_err(too_large)?,
        refresh: false,
    }))
}

/// Guards `stream`, just added as `handle`, if a `--guard` names it: its
/// guard is added and opened once, then the stream guarded, with the
/// option's message rate limit over each publication when it has one,
/// before any handle is issued.
#[cfg(target_os = "linux")]
fn guard<B: Backend>(
    driver: &mut EmbeddedDriver<SharedTerms, B>,
    options: &Options,
    stream: StreamOption,
    handle: StreamHandle,
) -> Result<(), StartError> {
    let Some(option) = options
        .guards
        .iter()
        .find(|guard| (guard.stream_id, guard.session_id) == (stream.stream_id, stream.session_id))
    else {
        return Ok(());
    };
    let refused = |error| StartError::Guard {
        guard: Box::new(option.clone()),
        error,
    };
    // A new guard is closed at epoch 1: the daemon opens it once, so its
    // streams' publications offer at once (the reopen is audited, with
    // operation 0). Closing it again is an operator's action.
    let guard = match driver.guard(&option.name) {
        Some(guard) => guard,
        None => {
            let guard = driver.add_guard(&option.name).map_err(refused)?;
            let _ = driver.reopen_guard(guard, 1, 0).map_err(refused)?;
            guard
        }
    };
    let rate = option.rate.map(|messages| {
        karyos_driver::GuardRate::publication(karyos_sys::rate_limit::RatePolicy {
            messages,
            bytes: None,
        })
    });
    driver
        .guard_stream(handle, guard, option.messages, rate)
        .map_err(refused)
}

/// The driver's admission settings from the command line.
#[cfg(target_os = "linux")]
#[must_use]
pub fn ipc_config(admission: &AdmissionOptions) -> IpcConfig {
    IpcConfig {
        dir: admission.dir.clone(),
        max_pending_hellos: admission.max_pending_hellos,
        hello_timeout: admission.hello_timeout,
        max_outbound_per_client: admission.max_outbound_per_client,
        fetch_deadline: admission.fetch_deadline,
        max_exports_per_client: admission.max_exports_per_client,
        max_fetches_per_client: admission.max_fetches_per_client,
        max_regions_per_fetch: admission.max_regions_per_fetch,
        max_fetch_bytes: admission.max_fetch_bytes,
        max_tools: admission.max_tools,
        client_send_buffer: None,
    }
}

/// Sets the driver's network trace hooks (`--trace-network`, ADR-0117):
/// a [`karyos_trace::NetworkTraceAgent`] per side, stamping with the host
/// clock and holding at most `journals` journals, so the network journals
/// (kinds 3 and 4) reach the trace mirror.
#[cfg(target_os = "linux")]
fn set_network_trace_hooks<B: Backend>(
    driver: &mut EmbeddedDriver<SharedTerms, B>,
    journals: usize,
) {
    use karyos_protocol::trace_hook::NetSide;
    use karyos_trace::{HostMonotonicClock, NetworkTraceAgent};
    let id = driver.driver_id();
    for side in [NetSide::Sender, NetSide::Receiver] {
        let agent = NetworkTraceAgent::new(id, HostMonotonicClock::new(1), journals);
        driver.set_network_trace_hook(side, Some(Box::new(agent)));
    }
}

/// The daemon's driver, alone or behind its Archive (`--archive`).
#[cfg(target_os = "linux")]
enum Serving<B: Backend> {
    /// The driver alone (boxed, as the Archive is).
    Plain(Box<EmbeddedDriver<SharedTerms, B>>),
    /// The driver behind the Archive's control server.
    Archive(Box<crate::daemon_archive::DaemonArchive<B>>),
}

#[cfg(target_os = "linux")]
impl<B: Backend> fmt::Debug for Serving<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(driver) => f.debug_tuple("Plain").field(driver).finish(),
            Self::Archive(archive) => f.debug_tuple("Archive").field(archive).finish(),
        }
    }
}

/// What a start has to say once a log subscriber exists
/// ([`Daemon::log_started`]): [`Daemon::start`] runs before the binary
/// installs one.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default)]
struct StartReport {
    /// The last error of the duty cycles run while the Archive started.
    cycle_error: Option<DriverError>,
}

/// A started daemon: its driver and the streams it configured. `B` is the
/// backend of its network.
pub struct Daemon<B: Backend = DefaultBackend> {
    #[cfg(target_os = "linux")]
    serving: Serving<B>,
    #[cfg(target_os = "linux")]
    streams: Vec<StreamHandle>,
    /// The configured streams of several lanes (`--stream`'s `lanes=`),
    /// whose lanes are among `streams`: each is removed as one.
    #[cfg(target_os = "linux")]
    aggregates: Vec<karyos_driver::embedded::AggregateHandle>,
    #[cfg(target_os = "linux")]
    linger: std::time::Duration,
    /// The duty loop's idle strategy, from the start on: it holds the
    /// driver's spin meter (`conductor spin time`, M5), and its longest
    /// sleep is the network's `conductor_duty_period`, which its
    /// `barrier_ack_timeout` is validated against (karyos#658), or the
    /// backoff's own 1 ms bound.
    #[cfg(target_os = "linux")]
    idle: BackoffIdle,
    /// What the start left to log.
    #[cfg(target_os = "linux")]
    start: StartReport,
    /// The last duty cycle error logged, so a repeated one is logged once.
    #[cfg(target_os = "linux")]
    last_error: Option<DriverError>,
    /// The endpoints whose capabilities are logged, with their epoch.
    #[cfg(target_os = "linux")]
    logged: Vec<(u64, u64)>,
    /// When to look for endpoints next.
    #[cfg(target_os = "linux")]
    next_check: Instant,
    #[cfg(not(target_os = "linux"))]
    never: core::convert::Infallible,
    #[cfg(not(target_os = "linux"))]
    backend: core::marker::PhantomData<B>,
}

impl<B: Backend> fmt::Debug for Daemon<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct("Daemon");
        #[cfg(target_os = "linux")]
        shown
            .field("serving", &self.serving)
            .field("streams", &self.streams)
            .field("aggregates", &self.aggregates)
            .field("linger", &self.linger)
            .field("last_error", &self.last_error);
        shown.finish_non_exhaustive()
    }
}

impl Daemon {
    /// Builds the driver from `options`, opening its admission socket, and
    /// adds the configured streams. With `--archive`, runs the driver's
    /// duty cycles on the calling thread while the Archive starts, so the
    /// socket is served throughout (karyos#1356).
    ///
    /// A start that is not complete at the driver's startup deadline
    /// (`--startup-timeout`) fails (karyos#1355): no client was admitted,
    /// and a `Hello` held for the start is closed with the driver. With
    /// `--archive` it fails at the deadline, seen from those duty cycles,
    /// and does not wait for the Archive's start.
    ///
    /// The network runs over the operating system's sockets. Options that name
    /// another backend, which a schema of the caller's can allow
    /// ([`crate::args::parse_with`]), are refused: [`Daemon::start_with`]
    /// takes it.
    ///
    /// # Errors
    ///
    /// Returns [`StartError`]; nothing is left running, but for one case:
    /// after [`StartError::StartupDeadline`] with `--archive`, the thread
    /// of the Archive's start may still be waiting for the disk. It ends
    /// with its part of the start and drops what it started, or ends with
    /// the process, as it does in `karyosd`, which exits.
    pub fn start(options: &Options) -> Result<Self, StartError> {
        let name = options.io.backend();
        if name != crate::config::DEFAULT_BACKEND {
            return Err(StartError::Backend {
                name: name.to_owned(),
            });
        }
        #[cfg(target_os = "linux")]
        {
            Self::over(options, |config, ipc| {
                EmbeddedDriver::with_ipc(config, ipc, Box::new(SystemClock::new()))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(StartError::Unsupported)
        }
    }
}

/// What `karyosd` does with its options: [`Daemon::start`], then
/// `install_log`, [`Daemon::log_started`] and [`Daemon::run`]. An error is the
/// line to print.
///
/// It has no type parameter, so its code is in the library. A binary that calls
/// the methods of [`Daemon`] itself compiles the driver a second time. For
/// `karyosd` alone: not part of the public interface.
#[doc(hidden)]
pub fn run_karyosd(
    options: &Options,
    stop: &AtomicBool,
    install_log: fn(&Options) -> Result<(), String>,
) -> Result<Shutdown, String> {
    let daemon = Daemon::start(options).map_err(|error| error.to_string())?;
    install_log(options)?;
    daemon.log_started(options);
    Ok(daemon.run(stop))
}

impl<B: Backend> Daemon<B> {
    /// [`Daemon::start`] with the network over `backend`, for a binary with a
    /// backend of its own (ADR-0145 rule 11). It then calls [`Daemon::run`] on
    /// the same thread: neither the backend nor its halves have to be `Send`.
    ///
    /// This entry point has no version, unlike the backend contract: a release may
    /// change it, and its changelog says what to write instead (ADR-0147).
    ///
    /// The backend is ready when it comes here. So the startup deadline does
    /// not cover its activation, during which no admission socket exists and
    /// nothing answers a probe: the backend keeps a bound of its own.
    ///
    /// The binary answers for what the options say of the backend:
    ///
    /// - The name in [`Options::io`] is not checked against `backend`.
    /// - The table of a backend is not read here. Only that of the sockets
    ///   backend sets the TX slots, the queues and the routes of an endpoint
    ///   and the capabilities that it needs. With any other one they are the
    ///   defaults, and no capability is required, unless the binary sets
    ///   `endpoint_tables` and `require` in the network of
    ///   [`Options::driver`] first. `multicast_loopback` of the file is there
    ///   already, for every backend.
    ///
    /// # Errors
    ///
    /// As [`Daemon::start`], but for the name of the backend, and
    /// [`StartError::Driver`] with [`DriverError::BackendWithoutNetwork`] when
    /// the network is off. The backend is dropped before this returns.
    pub fn start_with(options: &Options, backend: B) -> Result<Self, StartError> {
        #[cfg(target_os = "linux")]
        {
            Self::over(options, |config, ipc| {
                EmbeddedDriver::with_ipc_backend(config, ipc, Box::new(SystemClock::new()), backend)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = options;
            drop(backend);
            Err(StartError::Unsupported)
        }
    }

    /// The start over the driver that `make` builds.
    #[cfg(target_os = "linux")]
    fn over(
        options: &Options,
        make: impl FnOnce(
            DriverConfig,
            IpcConfig,
        ) -> Result<EmbeddedDriver<SharedTerms, B>, DriverError>,
    ) -> Result<Self, StartError> {
        let configs = declared_streams(options)?;
        let mut driver =
            make(options.driver, ipc_config(&options.admission)).map_err(|error| match error {
                // The driver knows the lengths; the path is the daemon's
                // to name (karyos#1421).
                DriverError::Sys(karyos_sys::SysError::SocketPath { length, limit }) => {
                    StartError::SocketPath {
                        path: options.admission.dir.join(karyos_sys::ipc::SOCKET_NAME),
                        length,
                        limit,
                    }
                }
                error => StartError::Driver(error),
            })?;
        // No client before the start is declared, below: a `Hello`
        // waits on its connection while probes are answered
        // (karyos#1356).
        driver.hold_hellos_until_startup_complete();
        if options.trace_network {
            set_network_trace_hooks(&mut driver, options.driver.max_trace_journals);
        }
        let mut streams = Vec::with_capacity(configs.len().checked_add(2).unwrap_or(0));
        let mut aggregates = Vec::new();
        for (stream, config) in configs {
            let refused = |error| StartError::Stream { stream, error };
            if stream.lanes > 1 {
                // One stream of that many lanes (karyos#1433), each
                // served with the quantum a network publication's
                // lanes get: four MTUs.
                let quantum = u64::from(config.buffer.mtu).saturating_mul(4);
                let aggregate = driver
                    .add_aggregate(karyos_driver::AggregateConfig {
                        stream: config,
                        quanta: vec![quantum; usize::from(stream.lanes)],
                    })
                    .map_err(refused)?;
                streams.extend(
                    (0..stream.lanes).filter_map(|lane| aggregate.lane(Lane::try_new(lane).ok()?)),
                );
                aggregates.push(aggregate);
            } else {
                let handle = driver.add_stream(config).map_err(refused)?;
                guard(&mut driver, options, stream, handle)?;
                streams.push(handle);
            }
        }
        // This thread drives the conductor from here on, through the
        // Archive's start and then in `serve`: its spin time is the
        // driver's `conductor spin time` (M5).
        let mut idle = BackoffIdle::default()
            .with_max_sleep(max_sleep(options.driver.network.as_ref()))
            .with_spin_meter(driver.take_spin_meter());
        let mut start = StartReport::default();
        let serving = match &options.archive {
            Some(archive) => {
                // R-CORE-35 (karyos#1356): the Archive's start waits
                // for the disk. The duty cycles run here meanwhile, on
                // the thread that owns the driver, so a probe is
                // answered `starting` and never left in the backlog.
                // They admit no client: its `Hello` is held.
                //
                // They also see the startup deadline pass (karyos#1355,
                // owner decision D82): the start fails then, and does
                // not wait for the Archive's, which may never end.
                let mut missed = None;
                let started = crate::daemon_archive::DaemonArchive::start(
                    driver,
                    &options.terms,
                    archive,
                    |driver| {
                        let work = driver.do_work().unwrap_or_else(|error| {
                            start.cycle_error = Some(error);
                            0
                        });
                        if driver.readiness() == Readiness::Failed(FailedReason::StartupDeadline) {
                            missed = Some(driver.uptime());
                            return ControlFlow::Break(());
                        }
                        idle.idle(work);
                        ControlFlow::Continue(())
                    },
                );
                let (archive, control) = match (started, missed) {
                    (Ok(started), _) => started,
                    (
                        Err(crate::daemon_archive::ArchiveStartError::Abandoned { during }),
                        Some(elapsed),
                    ) => {
                        return Err(StartError::StartupDeadline {
                            elapsed,
                            timeout: options.driver.startup_timeout,
                            cycle_error: start.cycle_error,
                            during: Some(during),
                        });
                    }
                    (Err(error), _) => return Err(StartError::Archive(error)),
                };
                streams.extend(control);
                Serving::Archive(Box::new(archive))
            }
            None => Serving::Plain(Box::new(driver)),
        };
        let mut daemon = Self {
            serving,
            streams,
            aggregates,
            linger: options.shutdown_linger,
            idle,
            start,
            last_error: None,
            logged: Vec::new(),
            next_check: Instant::now(),
        };
        // R-CORE-35: the configured streams, their guards and the
        // Archive exist, so a probe may now report ready. Past the
        // driver's startup deadline it reports failed for good, and a
        // daemon whose probe says failed must not serve (karyos#1355,
        // owner decision D82): the start fails. This is where a start
        // with no Archive finds its deadline missed, and one whose
        // Archive started between the last duty cycle and here.
        // Dropping the daemon stops the Archive and closes the socket
        // with every `Hello` held for the start, before a duty cycle
        // could admit one.
        if !daemon.driver_mut().startup_complete() {
            return Err(StartError::StartupDeadline {
                elapsed: daemon.driver_mut().uptime(),
                timeout: options.driver.startup_timeout,
                cycle_error: daemon.start.cycle_error,
                during: None,
            });
        }
        Ok(daemon)
    }

    /// Logs the start with the daemon's settings, once a subscriber is
    /// installed.
    ///
    /// The message text, `karyosd started`, is a readiness signal that
    /// runners parse: the conformance suite's contract
    /// (`crates/karyos-ffi/conformance/FORMAT.md`, Archive replays,
    /// "Readiness") and its reference runner
    /// (`crates/karyos-ffi/tests/conformance.rs`, `STARTED`) wait for this
    /// line before they connect a client (karyos#1351). It changes only
    /// together with them.
    ///
    /// After that line it logs what the start could not log itself: the
    /// last error of the duty cycles run while the Archive started
    /// (karyos#1356).
    pub fn log_started(&self, options: &Options) {
        #[cfg(target_os = "linux")]
        {
            tracing::info!(
                dir = %options.admission.dir.display(),
                instance = ?self.driver().instance().map(|instance| format!("{instance:032x}")),
                streams = self.streams.len(),
                max_clients = options.driver.max_clients,
                network = options.driver.network.is_some(),
                archive = ?options.archive.as_ref().map(|archive| archive.dir.display().to_string()),
                shutdown_linger_ms = u64::try_from(options.shutdown_linger.as_millis()).unwrap_or(u64::MAX),
                "karyosd started"
            );
            if let Some(error) = self.start.cycle_error {
                tracing::warn!(%error, "duty cycle error during the start");
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = options;
            match self.never {}
        }
    }

    /// Runs duty cycles until `stop` is set, then shuts down as the module
    /// documentation describes. [`stop_flag`](crate::signals::stop_flag) gives
    /// one that `SIGTERM` and `SIGINT` set.
    ///
    /// This entry point has no version, unlike the backend contract: a release may
    /// change it, and its changelog says what to write instead (ADR-0147).
    pub fn run(self, stop: &AtomicBool) -> Shutdown {
        #[cfg(target_os = "linux")]
        {
            self.serve(stop)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stop;
            match self.never {}
        }
    }
}

#[cfg(target_os = "linux")]
impl<B: Backend> Daemon<B> {
    /// The driver.
    fn driver(&self) -> &EmbeddedDriver<SharedTerms, B> {
        match &self.serving {
            Serving::Plain(driver) => driver,
            Serving::Archive(archive) => archive.driver(),
        }
    }

    /// The driver, mutably.
    fn driver_mut(&mut self) -> &mut EmbeddedDriver<SharedTerms, B> {
        match &mut self.serving {
            Serving::Plain(driver) => driver,
            Serving::Archive(archive) => archive.driver_mut(),
        }
    }

    /// Ends the Archive, if there is one: stops the boot recordings
    /// through the control path while duty cycles run, for at most
    /// `within`, then stops the agent and keeps the driver alone.
    fn end_archive(mut self, within: std::time::Duration) -> Self {
        let Serving::Archive(archive) = &mut self.serving else {
            return self;
        };
        // What the trace mirror holds is published before the trace
        // recording is asked to stop (ADR-0117); its stop may then wait
        // for the calibration journal (point 7), past which its last
        // ranges are `no_evidence` and the daemon stops.
        let within = within.saturating_add(archive.stop_wait());
        let deadline = Instant::now().checked_add(within);
        archive.drain_trace(deadline);
        archive.stop_recordings();
        // Through `cycle`, which logs an error: the end of the backend comes
        // once, and it is why the daemon then exits.
        while self.stopping_recordings()
            && deadline.is_none_or(|deadline| Instant::now() < deadline)
        {
            let _ = self.cycle();
            std::thread::yield_now();
        }
        if self.stopping_recordings() {
            tracing::warn!("boot recordings not confirmed stopped; the agent stops them");
        }
        let Self {
            serving,
            streams,
            aggregates,
            linger,
            idle,
            start,
            last_error,
            logged,
            next_check,
        } = self;
        let driver = match serving {
            Serving::Archive(archive) => Box::new(archive.shutdown()),
            Serving::Plain(driver) => driver,
        };
        tracing::info!("archive stopped");
        Self {
            serving: Serving::Plain(driver),
            streams,
            aggregates,
            linger,
            idle,
            start,
            last_error,
            logged,
            next_check,
        }
    }

    /// Whether the Archive still waits for an answer about a boot recording.
    fn stopping_recordings(&self) -> bool {
        matches!(&self.serving, Serving::Archive(archive) if archive.stopping())
    }

    fn serve(mut self, stop: &AtomicBool) -> Shutdown {
        // This loop drives the conductor with the idle strategy of the
        // start, which holds the driver's spin meter.
        let mut clients = self.driver().clients();
        while !stop.load(Ordering::Acquire) {
            let work = self.cycle();
            self.log_capabilities();
            clients = self.log_clients(clients);
            if let Some(terminal) = self.terminal(clients) {
                return terminal;
            }
            self.idle.idle(work);
        }
        tracing::info!(
            clients,
            streams = self.streams.len(),
            linger_ms = u64::try_from(self.linger.as_millis()).unwrap_or(u64::MAX),
            "shutdown requested"
        );
        // The Archive first, within the linger: its recordings, then its
        // agent; the driver serves on alone.
        let deadline = Instant::now().checked_add(self.linger);
        let linger = self.linger;
        self = self.end_archive(linger);
        self.driver_mut().stop_admitting();
        // A stream of several lanes is removed as one, all its lanes.
        for aggregate in self.aggregates.clone() {
            if let Err(error) = self.driver_mut().remove_aggregate(&aggregate) {
                tracing::warn!(%error, "stream removal failed");
            }
        }
        for stream in self.streams.clone() {
            match self.driver_mut().remove_stream(stream) {
                // A lane of such a stream, removed with it above.
                Ok(()) | Err(DriverError::LaneOfAggregate { .. }) => {}
                Err(error) => tracing::warn!(%error, "stream removal failed"),
            }
        }
        self.idle.reset();
        loop {
            let work = self.cycle();
            self.log_capabilities();
            clients = self.log_clients(clients);
            if let Some(terminal) = self.terminal(clients) {
                return terminal;
            }
            let left = self.unfreed();
            if clients == 0 && left == 0 {
                tracing::info!("shutdown complete");
                return Shutdown::Clean;
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                tracing::warn!(
                    clients,
                    streams = left,
                    "shutdown linger ended with clients attached or streams not freed"
                );
                return Shutdown::Lingering {
                    clients,
                    streams: left,
                };
            }
            self.idle.idle(work);
        }
    }

    /// [`Shutdown::Terminal`], logged as an error, once the driver is in
    /// its terminal state.
    fn terminal(&self, clients: usize) -> Option<Shutdown> {
        if !self.driver().is_terminal() {
            return None;
        }
        tracing::error!(
            clients,
            streams = self.unfreed(),
            "driver entered its terminal state; stopping"
        );
        Some(Shutdown::Terminal)
    }

    /// One duty cycle; its work, 0 on error. A duty cycle error is logged
    /// when it differs from the last one logged.
    fn cycle(&mut self) -> u32 {
        let done = match &mut self.serving {
            Serving::Plain(driver) => driver.do_work(),
            Serving::Archive(archive) => archive.cycle(),
        };
        match done {
            Ok(work) => work,
            Err(error) => {
                if self.last_error != Some(error) {
                    tracing::warn!(%error, "duty cycle error");
                    self.last_error = Some(error);
                }
                0
            }
        }
    }

    /// Logs each endpoint's capabilities (M3b) the first time a
    /// consistent read shows it at an epoch; forgets endpoints that left.
    /// Reads the CnC at most every [`CAPABILITY_CHECK`].
    fn log_capabilities(&mut self) {
        let now = Instant::now();
        if now < self.next_check {
            return;
        }
        self.next_check = now.checked_add(CAPABILITY_CHECK).unwrap_or(now);
        let endpoints =
            karyos_client::capabilities::endpoint_capabilities(&self.driver().counters());
        self.logged
            .retain(|(endpoint, _)| endpoints.iter().any(|found| found.endpoint == *endpoint));
        for found in endpoints.iter().filter(|found| found.consistent) {
            let epoch = found
                .gauges
                .iter()
                .find(|(label, _)| label == crate::capability_log::EPOCH)
                .map_or(0, |(_, epoch)| *epoch);
            if self.logged.contains(&(found.endpoint, epoch)) {
                continue;
            }
            self.logged
                .retain(|(endpoint, _)| *endpoint != found.endpoint);
            self.logged.push((found.endpoint, epoch));
            tracing::info!(
                endpoint = found.endpoint,
                epoch,
                capabilities = %crate::capability_log::line(&found.gauges),
                "endpoint capabilities"
            );
        }
    }

    /// Logs a change of the admitted client count; returns the new count.
    fn log_clients(&self, before: usize) -> usize {
        let clients = self.driver().clients();
        if clients != before {
            tracing::info!(clients, before, "clients changed");
        }
        clients
    }

    /// Configured streams not yet freed.
    fn unfreed(&self) -> usize {
        self.streams
            .iter()
            .filter(|&&stream| {
                !matches!(self.driver().stream_state(stream), Ok(StreamState::Freed))
            })
            .count()
    }
}

/// The duty loop's longest idle sleep: the backoff's default bound, cut to
/// the network's `conductor_duty_period` when that is shorter, so the
/// conductor runs at least once per period (karyos#658).
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the daemon runs on Linux only")
)]
fn max_sleep(network: Option<&karyos_driver::net::NetworkConfig>) -> std::time::Duration {
    let bound = BackoffIdle::default().max_sleep();
    network.map_or(bound, |network| {
        bound.min(std::time::Duration::from_nanos(
            network.agents.conductor_duty_period,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// karyos#1355: a missed startup deadline is one line that names the
    /// time and the deadline, and the last duty cycle error of the start
    /// when there was one (it may be why the start was slow, and nothing
    /// else reports it once the daemon does not log its start).
    #[test]
    fn a_missed_startup_deadline_names_the_duty_cycle_error_of_the_start() {
        let missed = |cycle_error| StartError::StartupDeadline {
            elapsed: 30_001_000_000,
            timeout: 30_000_000_000,
            cycle_error,
            during: None,
        };
        assert_eq!(
            missed(None).to_string(),
            "startup deadline missed: the start was not complete after 30.001s, past --startup-timeout 30s"
        );
        let with_error = missed(Some(DriverError::NetworkStart)).to_string();
        assert_eq!(
            with_error,
            format!(
                "{}; duty cycle error during the start: {}",
                missed(None),
                DriverError::NetworkStart
            )
        );
        assert_eq!(with_error.lines().count(), 1, "{with_error}");
    }

    /// karyos#1422 (ADR-0134, decision 6): the line names the step of the
    /// Archive's start under way, before the duty cycle error, on the same
    /// line.
    #[test]
    fn a_missed_startup_deadline_names_the_step_under_way() {
        let step = karyos_archive::agent::StartStep::Settle {
            recording: 7,
            policy: karyos_archive::segment::SyncPolicy::PerSegment,
        };
        let missed = StartError::StartupDeadline {
            elapsed: 30_001_000_000,
            timeout: 30_000_000_000,
            cycle_error: Some(DriverError::NetworkStart),
            during: Some(step.to_string()),
        }
        .to_string();
        assert_eq!(
            missed,
            format!(
                "startup deadline missed: the start was not complete after 30.001s, past --startup-timeout 30s, \
                 during the settle of recording 7, left open by a crash, which reads its last segment whole \
                 and the indexes of the others; the recordings settled before it stay settled, and the next \
                 start reads this one again; duty cycle error during the start: {}",
                DriverError::NetworkStart
            )
        );
        assert_eq!(missed.lines().count(), 1, "{missed}");
    }

    const STREAM: StreamOption = StreamOption {
        stream_id: 10,
        session_id: 1,
        allow_unconnected: false,
        lanes: 1,
    };

    /// karyos#658: the duty loop sleeps at most the network's
    /// `conductor_duty_period`, and never longer than its own 1 ms bound.
    #[test]
    fn the_duty_loop_sleeps_within_the_conductor_duty_period() {
        use std::time::Duration;

        use karyos_driver::agents::AgentConfig;
        use karyos_driver::net::NetworkConfig;

        let network = |conductor_duty_period| NetworkConfig {
            agents: AgentConfig {
                conductor_duty_period,
                ..AgentConfig::default()
            },
            ..NetworkConfig::default()
        };
        assert_eq!(max_sleep(None), Duration::from_millis(1));
        assert_eq!(
            max_sleep(Some(&network(250_000))),
            Duration::from_micros(250)
        );
        assert_eq!(
            max_sleep(Some(&network(5_000_000))),
            Duration::from_millis(1)
        );
        assert_eq!(
            max_sleep(Some(&NetworkConfig::default())),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn stream_config_takes_the_term_settings() {
        let options = Options::new(PathBuf::from("/d"));
        let config = stream_config(&options.terms, STREAM).unwrap();
        assert_eq!(
            config.buffer.term_length.get(),
            crate::args::DEFAULT_TERM_LENGTH
        );
        assert_eq!(
            config.buffer.max_reserved,
            crate::args::DEFAULT_TERM_LENGTH / 8
        );
        assert_eq!(config.buffer.stream_id, 10);
        assert_eq!(config.buffer.session_id, 1);
        let mut terms = options.terms;
        terms.max_reserved = Some(512);
        assert_eq!(
            stream_config(&terms, STREAM).unwrap().buffer.max_reserved,
            512
        );
        terms.term_length = 1000;
        assert_eq!(stream_config(&terms, STREAM), Err(StartError::InvalidTerms));
    }

    #[test]
    fn shutdown_codes() {
        assert_eq!(Shutdown::Clean.code(), 0);
        assert_eq!(
            Shutdown::Lingering {
                clients: 1,
                streams: 0
            }
            .code(),
            3
        );
        assert_eq!(Shutdown::Terminal.code(), 4);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_daemon_needs_linux() {
        let options = Options::new(PathBuf::from("/d"));
        assert!(matches!(
            Daemon::start(&options),
            Err(StartError::Unsupported)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_with_an_archive_starts_and_shuts_down_cleanly() {
        let dir = std::env::temp_dir().join(format!("karyosd-unit-archive-{}", std::process::id()));
        let archive =
            std::env::temp_dir().join(format!("karyosd-unit-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&archive);
        std::fs::create_dir_all(&archive).unwrap();
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.push(STREAM);
        options.archive = Some(crate::args::ArchiveOptions {
            dir: archive.clone(),
            requests: 100,
            responses: 101,
            retention_responses: None,
            records: vec![crate::args::RecordOption {
                stream_id: STREAM.stream_id,
                session_id: STREAM.session_id,
                sync: karyos_archive::segment::SyncPolicy::PerSegment,
            }],
            min_free: 0,
            seal_interval: crate::args::DEFAULT_ARCHIVE_SEAL_INTERVAL,
            anchor_interval: std::time::Duration::from_secs(3600),
            signer: None,
            copy_location: None,
            retention: None,
            time_evidence: false,
            calibration_journal: None,
            trace: None,
            time_requirements: Vec::new(),
            recovery_seal_budget: None,
            replications: Vec::new(),
            replicas: Vec::new(),
            trusted_network: false,
        });
        let daemon = Daemon::start(&options).unwrap();
        // The configured stream and the two control streams.
        assert_eq!(daemon.streams.len(), 3);
        let stop = AtomicBool::new(true);
        assert_eq!(daemon.run(&stop), Shutdown::Clean);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&archive);
    }

    /// Control streams that collide with a configured stream fail the
    /// start.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_archive_control_stream_that_collides_fails_the_start() {
        let dir = std::env::temp_dir().join(format!("karyosd-unit-collide-{}", std::process::id()));
        let archive = std::env::temp_dir().join(format!(
            "karyosd-unit-collide-catalog-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&archive).unwrap();
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.push(StreamOption {
            stream_id: 100,
            session_id: 0,
            allow_unconnected: false,
            lanes: 1,
        });
        options.archive = Some(crate::args::ArchiveOptions {
            dir: archive.clone(),
            requests: 100,
            responses: 101,
            retention_responses: None,
            records: Vec::new(),
            min_free: 0,
            seal_interval: crate::args::DEFAULT_ARCHIVE_SEAL_INTERVAL,
            anchor_interval: std::time::Duration::from_secs(3600),
            signer: None,
            copy_location: None,
            retention: None,
            time_evidence: false,
            calibration_journal: None,
            trace: None,
            time_requirements: Vec::new(),
            recovery_seal_budget: None,
            replications: Vec::new(),
            replicas: Vec::new(),
            trusted_network: false,
        });
        assert!(matches!(
            Daemon::start(&options),
            Err(StartError::Archive(
                crate::daemon_archive::ArchiveStartError::Stream(_)
            ))
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&archive);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_without_clients_shuts_down_cleanly() {
        let dir = std::env::temp_dir().join(format!("karyosd-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.push(STREAM);
        let daemon = Daemon::start(&options).unwrap();
        assert_eq!(daemon.streams.len(), 1);
        let stop = AtomicBool::new(true);
        assert_eq!(daemon.run(&stop), Shutdown::Clean);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// karyos#1433: `--stream`'s `lanes=<n>` configures one stream of n
    /// lanes. Each lane is a stream of the driver, which its cap and the
    /// sizing report count, and they are removed together at shutdown,
    /// which is clean only once every lane is freed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stream_of_several_lanes_is_configured_counted_and_removed_as_one() {
        let dir = std::env::temp_dir().join(format!("karyosd-unit-lanes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.push(StreamOption { lanes: 4, ..STREAM });
        options.streams.push(StreamOption {
            stream_id: 11,
            ..STREAM
        });
        // The report counts five streams: a cap of four refuses them.
        assert!(sizing_report(&options).is_ok());
        let mut capped = options.clone();
        capped.driver.max_streams = 4;
        assert!(matches!(sizing_report(&capped), Err(StartError::Sizing(_))));
        assert!(matches!(
            Daemon::start(&capped),
            Err(StartError::Stream { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let daemon = Daemon::start(&options).unwrap();
        assert_eq!(daemon.streams.len(), 5);
        assert_eq!(daemon.aggregates.len(), 1);
        let aggregate = daemon.aggregates.first().unwrap();
        assert_eq!(aggregate.lanes(), 4);
        for lane in 0..4 {
            let stream = aggregate.lane(Lane::try_new(lane).unwrap()).unwrap();
            assert!(daemon.streams.contains(&stream), "lane {lane}");
            assert!(!matches!(
                daemon.driver().stream_state(stream),
                Ok(StreamState::Freed) | Err(_)
            ));
        }
        let stop = AtomicBool::new(true);
        assert_eq!(daemon.run(&stop), Shutdown::Clean);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// karyos#1433: a stream's lanes are checked where the streams are
    /// declared, so options built in code, which the command line's
    /// checks never saw, are refused, and the sizing report and the start
    /// refuse the same input: a count of 0 or above the maximum, and a
    /// stream of several lanes that a guard, a conflation table or a
    /// recording names.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_streams_lanes_are_refused_by_the_report_and_the_start_alike() {
        let dir =
            std::env::temp_dir().join(format!("karyosd-unit-lanes-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut base = Options::new(dir.clone());
        base.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        let refused = |options: &Options, lanes: u8| {
            let report = matches!(
                sizing_report(options),
                Err(StartError::Lanes { stream, .. }) if stream.lanes == lanes
            );
            let start = matches!(
                Daemon::start(options),
                Err(StartError::Lanes { stream, .. }) if stream.lanes == lanes
            );
            (report, start)
        };
        for lanes in [0, Lane::COUNT + 1, u8::MAX] {
            let mut options = base.clone();
            options.streams.push(StreamOption { lanes, ..STREAM });
            assert_eq!(refused(&options, lanes), (true, true), "{lanes} lanes");
        }
        // A guard on a stream of two lanes would guard no lane of it.
        let mut guarded = base.clone();
        guarded.streams.push(StreamOption { lanes: 2, ..STREAM });
        guarded.guards.push(crate::args::GuardOption {
            name: "orders".to_owned(),
            stream_id: STREAM.stream_id,
            session_id: STREAM.session_id,
            messages: 4,
            rate: None,
        });
        assert_eq!(refused(&guarded, 2), (true, true));
        // So would a conflation table: it would conflate lane 0 alone.
        let mut conflated = base.clone();
        conflated.streams.push(StreamOption { lanes: 2, ..STREAM });
        conflated.conflations.push(ConflationOption {
            stream_id: STREAM.stream_id,
            session_id: STREAM.session_id,
            keys: 4,
            value_capacity: 64,
            journal_capacity: 4096,
        });
        assert_eq!(refused(&conflated, 2), (true, true));
        // And a recording, which would record lane 0 alone.
        let mut recorded = base.clone();
        recorded.streams.push(StreamOption { lanes: 2, ..STREAM });
        recorded.archive = Some(crate::args::ArchiveOptions {
            dir: dir.join("archive"),
            requests: 100,
            responses: 101,
            retention_responses: None,
            records: vec![crate::args::RecordOption {
                stream_id: STREAM.stream_id,
                session_id: STREAM.session_id,
                sync: karyos_archive::segment::SyncPolicy::PerSegment,
            }],
            min_free: 0,
            seal_interval: crate::args::DEFAULT_ARCHIVE_SEAL_INTERVAL,
            anchor_interval: std::time::Duration::from_secs(3600),
            signer: None,
            copy_location: None,
            retention: None,
            time_evidence: false,
            calibration_journal: None,
            trace: None,
            time_requirements: Vec::new(),
            recovery_seal_budget: None,
            replications: Vec::new(),
            replicas: Vec::new(),
            trusted_network: false,
        });
        assert_eq!(refused(&recorded, 2), (true, true));
        // Each names its own reason.
        for (options, reason) in [
            (&guarded, "a guard needs a stream of one lane"),
            (&conflated, "a conflation table needs a stream of one lane"),
            (&recorded, "a recording needs a stream of one lane"),
        ] {
            assert!(
                matches!(
                    sizing_report(options),
                    Err(StartError::Lanes { reason: said, .. }) if said == reason
                ),
                "{reason}"
            );
        }
        // The same stream with one lane, and the count at its bounds, pass.
        for lanes in [1, Lane::COUNT] {
            let mut options = base.clone();
            options.streams.push(StreamOption { lanes, ..STREAM });
            assert!(sizing_report(&options).is_ok(), "{lanes} lanes");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--guard` opens each named guard once at start, audited: two
    /// streams under one guard give one guard and one `Reopened` record,
    /// in process, operation 0, from the closed epoch 1 to the open 2.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_guard_is_opened_once_at_start_and_audited() {
        use karyos_driver::{AuditOutcome, Requester};

        let dir = std::env::temp_dir().join(format!("karyosd-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.push(STREAM);
        options.streams.push(StreamOption {
            stream_id: 11,
            ..STREAM
        });
        for stream_id in [10, 11] {
            options.guards.push(crate::args::GuardOption {
                name: "orders".to_owned(),
                stream_id,
                session_id: 1,
                messages: 4,
                rate: None,
            });
        }
        let daemon = Daemon::start(&options).unwrap();
        let audit = daemon.driver().guard_audit();
        assert_eq!(audit.records.len(), 1, "{audit:?}");
        let record = audit.records[0];
        assert_eq!(record.outcome, AuditOutcome::Reopened);
        assert_eq!(record.requester, Requester::InProcess);
        assert_eq!(record.operation, 0);
        let state = |word| karyos_sys::guard::decode(word).map(|state| (state.epoch, state.open));
        assert_eq!(
            (state(record.before), state(record.after)),
            (Ok((1, false)), Ok((2, true)))
        );
        let stop = AtomicBool::new(true);
        assert_eq!(daemon.run(&stop), Shutdown::Clean);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_duplicate_stream_fails_the_start() {
        let dir = std::env::temp_dir().join(format!("karyosd-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut options = Options::new(dir.clone());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        options.streams.extend([STREAM, STREAM]);
        assert!(matches!(
            Daemon::start(&options),
            Err(StartError::Stream {
                stream: STREAM,
                error: DriverError::DuplicateStream { .. }
            })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
