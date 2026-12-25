// SPDX-License-Identifier: Apache-2.0

//! `karyosd`'s Archive (`quantstratum-docs: karyos/design/archive-host.md`,
//! H3): the agent with its catalog in `--archive DIR`, its control server
//! on the request and response streams `--archive-control REQ,RESP`, and
//! the recordings `--record` starts at boot through that control path.
//!
//! - **Control streams.** The daemon adds REQ, concurrent, and RESP. Its
//!   server reads REQ with a required subscription and answers on RESP,
//!   which takes offers with no subscriber, so an answer nobody reads is
//!   not held.
//! - **Who may control it.** Under same-uid admission every admitted
//!   client runs as the daemon's own uid, and may control the Archive:
//!   the trust boundary is the daemon's uid. Per-client authorization
//!   comes with owner item 43. What is kept meanwhile is the audit trail
//!   (`tracing` target [`AUDIT`]): each grant on REQ and RESP (client,
//!   process, uid, role), each request (its correlation id, whose high 32
//!   bits a requester chooses and nobody authenticates, and its kind),
//!   and each answer (served or refused).
//! - **Disk.** A recording is refused while the free space of the
//!   archive's file system is below `--archive-min-free`; retention waits
//!   on ADR-0051 (owner item 14).
//! - **Boot recordings** go through the control path as a requester's
//!   `StartRecording`, with the correlation ids of [`DAEMON_REQUESTER`],
//!   and are audited alike. A shutdown stops them through the control
//!   path, then the agent, then hands the driver back.
//! - **Start.** Two parts of the start wait for the disk or for the
//!   agent: opening the replicas' stores, and starting the agent (the
//!   trust file read, the catalog and journals the agent makes durable
//!   before it reports, and its first two calls). Each runs on a thread of
//!   its own ([`START_THREAD`]), which ends with it, while the caller's
//!   thread, the driver's only owner, serves the driver (karyos#1356).
//!   The caller may end the start from there: `karyosd` does at its
//!   startup deadline (karyos#1355). The start's thread is then not
//!   waited for: it goes on alone and ends with its part of the start, or
//!   with the process, which is to the Archive's files what a crash at
//!   that point is.
//!   Those cycles answer probes and tools and admit no client: the daemon
//!   asked its driver to hold each `Hello` until the start is declared. So
//!   no client exists before the first cycle of the daemon's loop, which
//!   is also the one that asks for the boot recordings, as before.

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use karyos_archive::agent::{AgentConfig, ArchiveHandle, ReplaySink, StartProgress};
use karyos_archive::catalog::Recording;
use karyos_archive::control::{
    self, ControlMessage, ControlResponse, ResponseCode, StartRecording, StopRecording,
};
use karyos_archive::disk::StdDisk;
use karyos_archive::integrity::sealer::{SealedAtRecovery, SealingStop, SealingStopped};
use karyos_archive::recorder::Mode;
use karyos_archive::server::{
    ArchiveHost, ControlServer, HostRecording, HostRefusal, MAX_REQUEST, RequestSource,
    ResponseSink,
};
use karyos_client::{
    ClientConcurrentPublication, ClientPublication, ClientSubscription, ConcurrentOfferOutcome,
    MessageLimit, OfferOutcome,
};
use karyos_driver::embedded::{EmbeddedDriver, StreamHandle};
use karyos_driver::grant_audit::GrantAudit;
use karyos_driver::net::DefaultBackend;
use karyos_driver::{DriverError, StreamConfig};
use karyos_io::backend::driver::Backend;
use karyos_sys::log_buffer::{PublicationMode, Role};
use karyos_sys::term_bytes::SharedTerms;

use crate::archive::DriverHost;
use crate::args::{ArchiveOptions, RecordOption, StreamOption, TermOptions};
use crate::daemon_trace::TracePublisher;

/// The daemon's trace publisher: the driver's trace mirror on the trace
/// stream's publication (ADR-0117).
type DaemonTrace =
    TracePublisher<ClientPublication<SharedTerms>, karyos_sys::trace_mirror::TraceMirrorReader>;

/// The `tracing` target of the Archive's audit trail.
pub const AUDIT: &str = "karyos::archive::audit";

/// The high 32 bits of the correlation ids of the daemon's own requests:
/// its boot recordings and their stop.
pub const DAEMON_REQUESTER: u64 = 0xFFFF_FFFF << 32;

/// How long a clean shutdown waits, at most, for the signer to sign the
/// last heads (the integrity journal's and the time evidence entries').
pub const SHUTDOWN_SIGNING_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The name of the thread a part of the start that waits for the disk
/// runs on, for as long as that part lasts.
pub const START_THREAD: &str = "karyosd-start";

/// Concurrent handles on the request stream at once.
pub const REQUEST_PUBLISHERS: u8 = 8;

/// The most one message reserves on the request stream: the longest
/// request and its frame header, rounded up. A concurrent stream needs
/// `publishers × max_reserved` within half a term, which this keeps for
/// every term length from the smallest.
pub const REQUEST_MAX_RESERVED: u32 = 2048;

/// The request stream's spare slots: one per publisher, plus the cleaning
/// headroom.
pub const REQUEST_SPARE_SLOTS: u8 = REQUEST_PUBLISHERS + karyos_sys::log_buffer::CLEANING_HEADROOM;

/// Readers of the response stream at once. Every requester, the daemon's
/// own included, holds one handle on each control stream, so as many as
/// the request stream's publishers.
pub const RESPONSE_READERS: u8 = REQUEST_PUBLISHERS;

/// The response stream's spare slots. Each reader is optional
/// (`ArchiveConnection`, quantstratum-docs: karyos/design/ffi-archive.md),
/// so it takes a spare-slot credit, as the exclusive publication does;
/// plus the cleaning headroom.
pub const RESPONSE_SPARE_SLOTS: u8 =
    1 + RESPONSE_READERS + karyos_sys::log_buffer::CLEANING_HEADROOM;

const _: () = assert!(MAX_REQUEST + 32 <= REQUEST_MAX_RESERVED as usize);
const _: () = assert!(
    REQUEST_PUBLISHERS as u32 * REQUEST_MAX_RESERVED <= karyos_sys::sizing::MIN_TERM_LENGTH / 2
);

/// Why the Archive did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveStartError {
    /// A control stream was refused.
    Stream(DriverError),
    /// A handle of a control stream was refused.
    Handle(DriverError),
    /// The agent did not start: the catalog in the directory could not be
    /// opened or created.
    Agent(String),
    /// The caller ended the start before it was complete: its `serve`
    /// answered [`ControlFlow::Break`] ([`DaemonArchive::start`]).
    Abandoned {
        /// The step the start was in then (karyos#1422).
        during: String,
    },
}

impl std::fmt::Display for ArchiveStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stream(error) => write!(f, "archive control stream refused: {error}"),
            Self::Handle(error) => write!(f, "archive control handle refused: {error}"),
            Self::Agent(error) => write!(f, "archive agent did not start: {error}"),
            Self::Abandoned { during } => {
                write!(f, "archive start ended by the caller, during {during}")
            }
        }
    }
}

impl std::error::Error for ArchiveStartError {}

/// The agent's calibration source for
/// `--archive-calibration-journal <dir>` (ADR-0098 items 3 and 5;
/// karyos#1137): the journal on disk,
/// read again at each snapshot, so records `karyos-tools calibrate
/// append` adds while the daemon runs are seen. A missing journal reads
/// as empty until its producer makes it.
#[must_use]
pub fn calibration_source(
    journal: &std::path::Path,
) -> Box<dyn karyos_archive::integrity::time_producer::CalibrationSource> {
    Box::new(karyos_archive::integrity::calibration_journal::JournalSource::new(StdDisk, journal))
}

/// The calibration source `options` configure, as the daemon's start
/// sets it on the agent: [`calibration_source`] of
/// `--archive-calibration-journal`, or none.
#[must_use]
pub fn configured_calibration_source(
    options: &ArchiveOptions,
) -> Option<Box<dyn karyos_archive::integrity::time_producer::CalibrationSource>> {
    options
        .calibration_journal
        .as_deref()
        .map(calibration_source)
}

/// The head signing `signer` configures (karyos#966): its trust file read,
/// the `anchor_interval` applied.
fn signing(
    options: &ArchiveOptions,
    signer: &crate::args::SignerOption,
) -> Result<karyos_archive::agent::ArchiveSigning, ArchiveStartError> {
    use karyos_archive::integrity::signing::{BacklogPolicy, SigningConfig};
    let text = std::fs::read_to_string(&signer.trust).map_err(|error| {
        ArchiveStartError::Agent(format!("{}: {error}", signer.trust.display()))
    })?;
    let (trust, _, journal_id, time_evidence_journal_id) =
        crate::catalog_verify::parse_trust_journals(&text).map_err(|error| {
            ArchiveStartError::Agent(format!("{}: {error}", signer.trust.display()))
        })?;
    let interval = u64::try_from(options.anchor_interval.as_nanos()).ok();
    let config = SigningConfig::new(interval, BacklogPolicy::Coalesce)
        .map_err(|error| ArchiveStartError::Agent(error.to_string()))?;
    Ok(karyos_archive::agent::ArchiveSigning {
        trust,
        journal_id,
        time_evidence_journal_id,
        config,
        signer: Box::new(crate::archive_signer::CommandSigner::new(
            signer.program.clone(),
            &signer.public,
        )),
    })
}

/// The production host with the daemon's free-space floor in front of it. `B`,
/// the backend of the driver's network, is unstable until R-CORE-26.
pub struct DaemonHost<B: Backend = DefaultBackend> {
    inner: DriverHost<SharedTerms, B>,
    dir: PathBuf,
    min_free: u64,
    /// The retention state answer stream (`--archive-control`'s third id,
    /// ADR-0101) and its publication, shared by every answer on it.
    retention: Option<(i32, Arc<Mutex<Responses>>)>,
}

impl<B: Backend> std::fmt::Debug for DaemonHost<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonHost")
            .field("inner", &self.inner)
            .field("dir", &self.dir)
            .field("min_free", &self.min_free)
            .field("retention", &self.retention)
            .finish()
    }
}

/// A retention state answer's sink: the daemon's one retention state
/// stream, shared by its answers one at a time.
#[derive(Debug)]
struct SharedResponses(Arc<Mutex<Responses>>);

impl ResponseSink for SharedResponses {
    fn send(&mut self, message: &[u8]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send(message)
    }
}

impl<B: Backend> DaemonHost<B> {
    /// The driver.
    #[must_use]
    pub fn driver(&self) -> &EmbeddedDriver<SharedTerms, B> {
        self.inner.driver()
    }

    /// The driver, mutably.
    pub fn driver_mut(&mut self) -> &mut EmbeddedDriver<SharedTerms, B> {
        self.inner.driver_mut()
    }
}

impl<B: Backend> ArchiveHost for DaemonHost<B> {
    fn open_recording(
        &mut self,
        request: &StartRecording<'_>,
    ) -> Result<HostRecording, HostRefusal> {
        let free = karyos_sys::fs::free_bytes(&self.dir).map_err(|error| {
            HostRefusal(format!("free space of the archive unreadable: {error}"))
        })?;
        if free < self.min_free {
            tracing::warn!(
                target: AUDIT,
                correlation_id = request.correlation_id,
                stream_id = request.stream_id,
                session_id = request.session_id,
                free,
                min_free = self.min_free,
                "recording refused: the archive's file system is below its free-space floor"
            );
            return Err(HostRefusal(format!(
                "{free} bytes free, below the archive's floor of {}",
                self.min_free
            )));
        }
        self.inner.open_recording(request)
    }

    fn open_replay(
        &mut self,
        request: &control::Replay<'_>,
        recording: &Recording,
        replay_id: u64,
        from: u64,
        to: u64,
    ) -> Result<Box<dyn ReplaySink + Send>, HostRefusal> {
        self.inner
            .open_replay(request, recording, replay_id, from, to)
    }

    /// Only the configured retention state stream, on `karyos:ipc`: the
    /// requester subscribed to it before it asked (ADR-0101).
    fn open_response(
        &mut self,
        stream_id: i32,
        channel: &str,
    ) -> Result<Box<dyn ResponseSink + Send>, HostRefusal> {
        match &self.retention {
            Some((configured, responses))
                if *configured == stream_id && channel == "karyos:ipc" =>
            {
                Ok(Box::new(SharedResponses(Arc::clone(responses))))
            }
            Some((configured, _)) => Err(HostRefusal(format!(
                "retention state is answered on karyos:ipc stream {configured} only"
            ))),
            None => Err(HostRefusal(
                "no retention state stream is configured (--archive-control's third id)".to_owned(),
            )),
        }
    }

    fn free_space(&self) -> (u64, u64) {
        let free = karyos_sys::fs::free_bytes(&self.dir).unwrap_or(control::FREE_UNKNOWN);
        (self.min_free, free)
    }
}

/// The request stream as the server reads it, each request audited.
#[derive(Debug)]
pub struct Requests(ClientSubscription<SharedTerms>);

impl RequestSource for Requests {
    fn next(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut length = None;
        let _ = self.0.poll(
            |bytes, _| {
                // A request longer than `out` is dropped (the trait's
                // contract), and audited as such.
                match out.get_mut(..bytes.len()) {
                    Some(into) => {
                        into.copy_from_slice(bytes);
                        length = Some(bytes.len());
                    }
                    None => tracing::warn!(
                        target: AUDIT,
                        length = bytes.len(),
                        "request dropped: longer than any request"
                    ),
                }
            },
            MessageLimit::new(1),
        );
        if let Some(length) = length {
            audit_request(out.get(..length).unwrap_or_default());
        }
        length
    }
}

/// The response stream as the server writes it, each answer audited once
/// it is sent.
#[derive(Debug)]
pub struct Responses(ClientPublication<SharedTerms>);

impl ResponseSink for Responses {
    fn send(&mut self, message: &[u8]) -> bool {
        let sent = matches!(self.0.offer(message), Ok(OfferOutcome::Accepted { .. }));
        if sent
            && let Ok(ControlMessage::ControlResponse(response)) = ControlMessage::decode(message)
        {
            audit_response(&response);
        }
        sent
    }

    fn max_message(&self) -> usize {
        usize::try_from(self.0.max_message_length()).unwrap_or(usize::MAX)
    }
}

/// Logs a request: its correlation id (requester half not authenticated)
/// and kind.
fn audit_request(bytes: &[u8]) {
    let (kind, correlation_id) = match ControlMessage::decode(bytes) {
        Ok(ControlMessage::StartRecording(request)) => ("start recording", request.correlation_id),
        Ok(ControlMessage::StopRecording(request)) => ("stop recording", request.correlation_id),
        Ok(ControlMessage::ListRecordings(request)) => ("list recordings", request.correlation_id),
        Ok(ControlMessage::Replay(request)) => ("replay", request.correlation_id),
        Ok(ControlMessage::StopReplay(request)) => ("stop replay", request.correlation_id),
        Ok(ControlMessage::RetentionState(request)) => ("retention state", request.correlation_id),
        Ok(_) => ("not a request", 0),
        Err(_) => ("malformed", 0),
    };
    tracing::info!(
        target: AUDIT,
        kind,
        correlation_id,
        requester = correlation_id >> 32,
        "archive request (requester half unauthenticated)"
    );
}

/// Logs an answer: served or refused, with its correlation id.
fn audit_response(response: &ControlResponse<'_>) {
    if response.code == ResponseCode::Ok {
        tracing::info!(
            target: AUDIT,
            correlation_id = response.correlation_id,
            id = response.id,
            "archive request served"
        );
    } else {
        tracing::warn!(
            target: AUDIT,
            correlation_id = response.correlation_id,
            code = ?response.code,
            message = response.message,
            "archive request refused"
        );
    }
}

/// Logs a grant on a control stream.
fn audit_grant(audit: GrantAudit) {
    tracing::info!(
        target: AUDIT,
        client = audit.client,
        pid = ?audit.pid,
        uid = ?audit.uid,
        stream_id = audit.stream_id,
        session_id = audit.session_id,
        role = ?audit.role,
        registration = audit.registration,
        "archive control stream granted"
    );
}

/// A request of the daemon's own, and what it waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// A boot recording's start.
    Start(RecordOption),
    /// A started recording's stop.
    Stop(u64),
}

/// The daemon as a requester: its boot recordings, then their stop at
/// shutdown. It drops its handles when nothing waits, so an idle reader
/// never holds the response stream.
#[derive(Debug)]
struct Requester {
    requests: Option<ClientConcurrentPublication<SharedTerms>>,
    responses: Option<ClientSubscription<SharedTerms>>,
    /// Requests encoded and not offered yet, with their correlation id.
    queued: Vec<(u64, Vec<u8>)>,
    /// Requests offered and not answered yet.
    waiting: Vec<(u64, Asked)>,
    /// The recordings started, for their stop.
    started: Vec<u64>,
    next: u64,
}

impl Requester {
    fn ask(&mut self, asked: Asked, channel: &str) {
        // The low 32 bits number the daemon's requests: never wrapped, a
        // request past them is not sent.
        let (Some(next), true) = (self.next.checked_add(1), self.next <= u64::from(u32::MAX))
        else {
            tracing::error!(?asked, "archive request ids of the daemon exhausted");
            return;
        };
        let correlation_id = DAEMON_REQUESTER | self.next;
        self.next = next;
        let message = match asked {
            Asked::Start(record) => ControlMessage::StartRecording(StartRecording {
                correlation_id,
                stream_id: record.stream_id,
                session_id: record.session_id,
                mode: Mode::Required,
                sync_policy: record.sync,
                segment_length: 0,
                channel,
            }),
            Asked::Stop(recording_id) => ControlMessage::StopRecording(StopRecording {
                correlation_id,
                recording_id,
            }),
        };
        let mut out = vec![0u8; MAX_REQUEST];
        match message.encode(&mut out) {
            Ok(length) => {
                out.truncate(length);
                self.queued.push((correlation_id, out));
                self.waiting.push((correlation_id, asked));
            }
            Err(error) => tracing::error!(%error, ?asked, "archive request not encoded"),
        }
    }

    /// Offers what is queued and reads the answers; true while anything
    /// waits.
    fn serve(&mut self) -> bool {
        if let Some(requests) = &mut self.requests {
            while let Some((_, message)) = self.queued.first() {
                match requests.offer(message) {
                    Ok(ConcurrentOfferOutcome::Accepted { .. }) => {
                        let _ = self.queued.remove(0);
                    }
                    _ => break,
                }
            }
        }
        let mut answers = Vec::new();
        if let Some(responses) = &mut self.responses {
            let _ = responses.poll(
                |bytes, _| {
                    if let Ok(ControlMessage::ControlResponse(response)) =
                        ControlMessage::decode(bytes)
                        && response.correlation_id >> 32 == DAEMON_REQUESTER >> 32
                    {
                        answers.push((response.correlation_id, response.code, response.id));
                    }
                },
                MessageLimit::new(16),
            );
        }
        for (correlation_id, code, id) in answers {
            let Some(at) = self
                .waiting
                .iter()
                .position(|(waited, _)| *waited == correlation_id)
            else {
                continue;
            };
            let (_, asked) = self.waiting.swap_remove(at);
            match (asked, code) {
                (Asked::Start(record), ResponseCode::Ok) => {
                    tracing::info!(
                        recording = id,
                        stream_id = record.stream_id,
                        session_id = record.session_id,
                        "boot recording started"
                    );
                    self.started.push(id);
                }
                (Asked::Start(record), code) => tracing::error!(
                    ?code,
                    stream_id = record.stream_id,
                    session_id = record.session_id,
                    "boot recording refused"
                ),
                (Asked::Stop(recording), code) => {
                    tracing::info!(recording, ?code, "boot recording stopped");
                }
            }
        }
        !self.waiting.is_empty()
    }
}

/// The Archive of a running daemon: the control server over the daemon's
/// driver, and the daemon's own requests. `B`, the backend of the driver's
/// network, is unstable until R-CORE-26.
pub struct DaemonArchive<B: Backend = DefaultBackend> {
    server: ControlServer<DaemonHost<B>, Requests, Responses>,
    requester: Requester,
    /// The replications this source pushes (ADR-0102).
    replications: crate::daemon_replication::Replications,
    /// The replications this Archive accepts as a replica (ADR-0102).
    replicas: crate::daemon_replica::Replicas,
    /// The driver's dropped grant audits last seen: a growth is logged, so
    /// a hole in the audit trail is never silent.
    audits_dropped: u64,
    /// The signing alarm last logged: a change is logged once (karyos#1031).
    signing_alarm: bool,
    /// The catalog records the agent's start chained, still to log; 0 once
    /// logged, and when it chained none (karyos#1365).
    chained_at_start: u64,
    /// The recordings the agent's start found contradicted by the
    /// journal, and their catalog records it left unchained, still to
    /// log; 0 and none once logged (karyos#1365).
    conflict_at_start: (u64, Vec<u64>),
    /// The sealed ranges the agent's start found missing from the archive
    /// directory, still to log; none once logged (karyos#1376).
    missing_at_start: Vec<karyos_archive::integrity::damage::MissingSealed>,
    /// The recordings the agent's start could not bring to their settled
    /// state, still to log; none once logged (karyos#1384, karyos#1389).
    unrecovered_at_start: Vec<karyos_archive::agent::Unrecovered>,
    /// The stopped recordings the agent's start found unsealed past a loss
    /// they recorded, still to log; none once logged (karyos#1380).
    unsealed_at_start: Vec<SealingStopped>,
    /// The recordings whose sealing stopped while this Archive ran, as
    /// last logged: a growth is logged (karyos#1380).
    sealing_stopped: u64,
    /// What the agent's start sealed at recovery, still to log; nothing
    /// once logged (karyos#1391).
    sealed_at_recovery: SealedAtRecovery,
    /// The time the agent's start had for that sealing
    /// (`ArchiveOptions::recovery_seal_budget`), which the line names.
    seal_budget: Option<std::time::Duration>,
    /// What the start found in the calibration journal for the declared
    /// trace clock, when that is nothing newer than the calibration wait,
    /// still to log; `None` once logged (karyos#1390).
    stale_trace_feed: Option<StaleTraceFeed>,
    /// The trace mirror's publisher (`--archive-trace-record`, ADR-0117).
    trace: Option<DaemonTrace>,
    /// How long the trace recording's stop may wait for the calibration
    /// journal (`--archive-calibration-wait`, ADR-0117 point 7); zero
    /// without a declared clock.
    trace_wait: std::time::Duration,
    /// The agent's reports of the trace records past the declared
    /// granularity (karyos#1377), read again when they change.
    trace_past: karyos_archive::agent::TracePastReports,
    /// Their change count as last read.
    trace_past_seen: u64,
    /// The recordings whose first such record is logged, each with
    /// whether its totals are logged too.
    trace_past_logged: Vec<(u64, bool)>,
}

impl<B: Backend> std::fmt::Debug for DaemonArchive<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonArchive").finish_non_exhaustive()
    }
}

/// The text of the `archive start sealed the tails` warning for what the
/// agent's start sealed at recovery, `budget` being its time for that
/// sealing (karyos#1420). Of what the start left it says what the code
/// knows of the recording its time was over at
/// ([`SealedAtRecovery::over_at`], which it names): if the start kept
/// seals of it, it stopped with progress kept, and the next start reads
/// its index files again and goes on from where they end; if it kept
/// none, it stopped before any progress on it, and the next start begins
/// it again and, if it reaches it as late, stops there again. Either way
/// a start makes progress on it only if its time leaves room to read the
/// recording's index files and seal a range of it.
fn sealed_at_recovery_text(
    sealed: &SealedAtRecovery,
    budget: Option<std::time::Duration>,
) -> String {
    use std::fmt::Write as _;

    let mut text = String::from(
        "archive start sealed the tails of recordings that an earlier run left open and \
         unsealed: these seals attest the bytes as this start found them, not as they were \
         written, and `karyos-catalog verify` marks their ranges `sealed_at_recovery`; \
         `unread` counts the recordings left with an unsealed tail, which the directory did \
         not serve or whose bytes do not match the checksums of the recording's index; \
         `left_recordings` counts those this start did not seal to their end because its \
         time for the sealing, half of --startup-timeout, was over, and `left_bytes` at \
         most their bytes still to seal: they stay unsealed, as `karyos-catalog verify` \
         reports them",
    );
    if sealed.left_recordings == 0 {
        return text;
    }
    let budget = budget.map_or_else(|| "none".to_owned(), |budget| format!("{budget:?}"));
    let at = sealed.over_at.map_or_else(String::new, |recording| {
        format!(" at recording {recording}")
    });
    let _ = if sealed.over_at_seals > 0 {
        write!(
            text,
            "; this start's time for the sealing, {budget}, was over{at} after it kept \
             seals of it, and the next start reads its index files again and goes on \
             from where they end, if its time leaves room for that read and a range"
        )
    } else {
        write!(
            text,
            "; this start's time for the sealing, {budget}, was over{at} before it kept \
             any seal of it, so the next start begins it again, reading its index files \
             again, and a start that reaches it as late stops there again: only a start \
             whose --startup-timeout leaves room to read its index files and seal a range \
             of it gets past it"
        )
    };
    text
}

impl<B: Backend> DaemonArchive<B> {
    /// Adds the control streams to `driver`, audits their grants, starts
    /// the agent in `options.dir`, and asks for the boot recordings.
    /// Returns the Archive and the control streams, which the daemon
    /// removes at shutdown.
    ///
    /// The replicas' stores and the agent's start wait for the disk. While
    /// they do, `serve` is called with the driver on the calling thread,
    /// again and again and at least once: the caller runs a duty cycle and
    /// idles there, so the driver's admission socket is served throughout
    /// (karyos#1356). The driver never leaves the calling thread.
    ///
    /// `serve` answers whether the start goes on. On
    /// [`ControlFlow::Break`] the start ends at once with
    /// [`ArchiveStartError::Abandoned`], without waiting for the part of it
    /// that waits for the disk: that part's thread is left to end alone
    /// and what it started is dropped there (karyos#1355).
    ///
    /// The agent's [`AgentConfig::recovery_seal_budget`] is
    /// `options.recovery_seal_budget`: how long its start may have run
    /// when it stops sealing the tails earlier runs left unsealed and goes
    /// on, leaving the rest to the next start (karyos#1420); `parse` sets
    /// it to half the startup deadline.
    ///
    /// # Errors
    ///
    /// [`ArchiveStartError`]; the driver is dropped with what it holds.
    pub fn start(
        mut driver: EmbeddedDriver<SharedTerms, B>,
        terms: &TermOptions,
        options: &ArchiveOptions,
        mut serve: impl FnMut(&mut EmbeddedDriver<SharedTerms, B>) -> ControlFlow<()>,
    ) -> Result<(Self, Vec<StreamHandle>), ArchiveStartError> {
        let mut configs = control_configs(terms, options)?.into_iter();
        let (Some(requests_config), Some(responses_config)) = (configs.next(), configs.next())
        else {
            return Err(ArchiveStartError::Stream(DriverError::InvalidConfig));
        };
        let retention_config = configs.next();
        let requests = driver
            .add_stream(requests_config)
            .map_err(ArchiveStartError::Stream)?;
        let responses = driver
            .add_stream(responses_config)
            .map_err(ArchiveStartError::Stream)?;
        let retention_stream = match retention_config {
            Some(config) => Some(
                driver
                    .add_stream(config)
                    .map_err(ArchiveStartError::Stream)?,
            ),
            None => None,
        };
        let mut control = vec![requests, responses];
        control.extend(retention_stream);
        // The trace clock's epoch, derived at start: refused when the boot
        // or namespace identity is unreadable (ADR-0117, point 3).
        let declared = declared_trace_clock(options)?;
        let trace_stream = match &options.trace {
            Some(trace) => Some(
                driver
                    .add_stream(control_config(
                        terms,
                        StreamOption {
                            stream_id: trace.stream_id,
                            session_id: trace.session_id,
                            allow_unconnected: false,
                            lanes: 1,
                        },
                    )?)
                    .map_err(ArchiveStartError::Stream)?,
            ),
            None => None,
        };
        for &stream in &control {
            driver
                .audit_grants(stream)
                .map_err(ArchiveStartError::Stream)?;
        }
        let replications = crate::daemon_replication::Replications::start(
            &mut driver,
            terms,
            &options.replications,
            options.trusted_network,
        )
        .map_err(|error| ArchiveStartError::Agent(error.to_string()))?;
        // The replicas' stores are opened on a thread of their own while
        // the driver is served here; their subscriptions are the driver's,
        // taken here.
        let replica_error = |error: crate::daemon_replica::ReplicaStartError| {
            ArchiveStartError::Agent(error.to_string())
        };
        // What the thread reads is its own: it may outlive this call.
        let open_replicas = {
            let dir = options.dir.clone();
            let replicas = options.replicas.clone();
            let trusted_network = options.trusted_network;
            move || crate::daemon_replica::Replicas::open(&dir, &replicas, trusted_network)
        };
        let opened = if options.replicas.is_empty() {
            open_replicas()
        } else {
            serving_while(&mut driver, &mut serve, open_replicas, || {
                "the open of the replicas' stores".to_owned()
            })?
        }
        .map_err(replica_error)?;
        let replicas = crate::daemon_replica::Replicas::subscribe(
            &mut driver,
            options.copy_location.unwrap_or([0; 32]),
            opened,
        )
        .map_err(replica_error)?;
        let handle = ArchiveStartError::Handle;
        let reading = Requests(driver.subscribe(requests, Role::Required).map_err(handle)?);
        let writing = Responses(driver.publication(responses).map_err(handle)?);
        let retention = match (options.retention_responses, retention_stream) {
            (Some(id), Some(stream)) => Some((
                id,
                Arc::new(Mutex::new(Responses(
                    driver.publication(stream).map_err(handle)?,
                ))),
            )),
            _ => None,
        };
        let requester = Requester {
            requests: Some(driver.concurrent_publication(requests).map_err(handle)?),
            responses: Some(
                driver
                    .subscribe(responses, Role::Optional)
                    .map_err(handle)?,
            ),
            queued: Vec::new(),
            waiting: Vec::new(),
            started: Vec::new(),
            next: 1,
        };
        let trace = match trace_stream {
            Some(stream) => {
                control.push(stream);
                let own = trace_self(options, declared.as_ref())?;
                let publication = driver.publication(stream).map_err(handle)?;
                Some(TracePublisher::with_requirements(
                    publication,
                    driver.trace_mirror(),
                    own,
                    &options.time_requirements,
                ))
            }
            None => None,
        };
        // The agent's start waits for the disk and for the agent, on its
        // own thread; the driver stays here and is served meanwhile.
        let (agent, stale_trace_feed) = {
            let options = options.clone();
            let progress = StartProgress::default();
            let after = AfterStart::default();
            let (observed, after_observed) = (progress.clone(), after.clone());
            serving_while(
                &mut driver,
                &mut serve,
                move || start_agent(&options, declared, observed, &after_observed),
                || {
                    after.step().map_or_else(
                        || {
                            progress.step().map_or_else(
                                || "the Archive's start, before the open of its catalog".to_owned(),
                                |step| step.to_string(),
                            )
                        },
                        str::to_owned,
                    )
                },
            )??
        };
        let chained_at_start = agent.catalog_records_chained_at_start();
        let trace_past = agent.trace_past_reports();
        let conflict_at_start = (
            agent.catalog_records_in_conflict_at_start(),
            agent.recordings_in_conflict_at_start(),
        );
        let missing_at_start = agent.sealed_ranges_missing_at_start();
        let unrecovered_at_start = agent.recordings_unrecovered_at_start();
        let unsealed_at_start = agent.sealing_stopped_at_start();
        let sealed_at_recovery = agent.sealed_at_recovery();
        let host = DaemonHost {
            inner: DriverHost::new(driver),
            dir: options.dir.clone(),
            min_free: options.min_free,
            retention,
        };
        let mut archive = Self {
            server: ControlServer::new(agent, host, reading, writing),
            requester,
            replications,
            replicas,
            audits_dropped: 0,
            signing_alarm: false,
            chained_at_start,
            conflict_at_start,
            missing_at_start,
            unrecovered_at_start,
            unsealed_at_start,
            sealing_stopped: 0,
            sealed_at_recovery,
            seal_budget: options.recovery_seal_budget,
            stale_trace_feed,
            trace,
            trace_wait: options
                .trace
                .filter(|trace| trace.clock.is_some())
                .map_or(std::time::Duration::ZERO, |trace| trace.calibration_wait),
            trace_past,
            trace_past_seen: 0,
            trace_past_logged: Vec::new(),
        };
        for record in &options.records {
            archive.requester.ask(Asked::Start(*record), "karyos:ipc");
        }
        if let Some(trace) = &options.trace {
            let record = RecordOption {
                stream_id: trace.stream_id,
                session_id: trace.session_id,
                sync: trace_sync(options.seal_interval),
            };
            archive.requester.ask(Asked::Start(record), "karyos:ipc");
        }
        archive.release_idle_requester();
        Ok((archive, control))
    }

    /// The driver.
    #[must_use]
    pub fn driver(&self) -> &EmbeddedDriver<SharedTerms, B> {
        self.server.host().driver()
    }

    /// The driver, mutably.
    pub fn driver_mut(&mut self) -> &mut EmbeddedDriver<SharedTerms, B> {
        self.server.host_mut().driver_mut()
    }

    /// One cycle: the driver's duty, the server's, the replays that ended,
    /// the daemon's own requests and the grants to audit.
    ///
    /// # Errors
    ///
    /// The driver's duty cycle error; the rest still runs.
    pub fn cycle(&mut self) -> Result<u32, DriverError> {
        let work = self.driver_mut().do_work();
        let traced = self.trace.as_mut().is_some_and(TracePublisher::publish);
        let served = self.server.duty();
        self.server.host_mut().inner.finish_ended();
        let _ = self.requester.serve();
        self.release_idle_requester();
        // After the answers are read: a recording whose stop was just
        // answered has its totals in this cycle (karyos#1377).
        self.report_trace_past();
        let (agent, host) = self.server.agent_and_host_mut();
        let replicated = self.replications.duty(agent, host.driver_mut())
            | self.replicas.duty(host.driver_mut());
        self.driver_mut().drain_grant_audits(audit_grant);
        // Drained every cycle, the queue should never overflow; if it does,
        // the audit has a hole, which is logged with the new total.
        let dropped = self.driver().grant_audits_dropped();
        if dropped > self.audits_dropped {
            tracing::warn!(
                target: AUDIT,
                dropped,
                before = self.audits_dropped,
                "grant audits dropped: the audit trail has a hole"
            );
            self.audits_dropped = dropped;
        }
        self.report_signing();
        self.report_chained_at_start();
        self.report_missing_at_start();
        self.report_sealed_at_recovery();
        self.report_stale_trace_feed();
        self.report_unsealed_at_start();
        self.report_unrecovered_at_start();
        self.report_sealing_stopped();
        // A request served counts as work, so the idle strategy does not
        // back off while requests arrive.
        work.map(|work| {
            if served || replicated || traced {
                work.max(1)
            } else {
                work
            }
        })
    }

    /// Logs, once, what the agent's start found between the catalog and
    /// the integrity journal (karyos#1365).
    ///
    /// As a warning, the catalog records it chained because they had no
    /// chain record ([`ArchiveHandle::catalog_records_chained_at_start`]):
    /// their chain records are later than the changes. The line says what
    /// was seen; the cause is one of three, which it names: an earlier run
    /// stopped between a record and its chain record, an earlier run kept
    /// recording after its integrity work failed, or the catalog is older
    /// than its sealing.
    ///
    /// As an error, the recordings the journal contradicts
    /// ([`ArchiveHandle::recordings_in_conflict_at_start`]), at most
    /// [`CONFLICTS_LOGGED`] of them, with the count of their catalog
    /// records it left unchained
    /// ([`ArchiveHandle::catalog_records_in_conflict_at_start`], which is
    /// 0 when a record is gone from the catalog and the rest are chained):
    /// the catalog and the journal disagree, which no unclean stop
    /// explains.
    ///
    /// A start that found neither logs nothing. The start cannot log:
    /// the daemon installs its log subscriber after it, so the first
    /// cycle does.
    fn report_chained_at_start(&mut self) {
        let chained = std::mem::take(&mut self.chained_at_start);
        if chained > 0 {
            tracing::warn!(
                catalog_records = chained,
                "archive start chained catalog records that had no chain record in the \
                 integrity journal: an earlier run stopped before chaining them, its \
                 integrity work failed, or the catalog is older than its sealing"
            );
        }
        let (conflicting, recordings) = std::mem::take(&mut self.conflict_at_start);
        if !recordings.is_empty() {
            tracing::error!(
                recordings = recordings.len(),
                listed = ?conflicts_logged(&recordings),
                catalog_records = conflicting,
                "archive catalog and integrity journal disagree about these recordings: the \
                 journal chains catalog records of them that the catalog does not hold; \
                 their catalog records found without a chain record were left unchained, \
                 and every start reports this"
            );
        }
    }

    /// Logs, once, the sealed ranges the agent's start found missing from
    /// the archive directory
    /// ([`ArchiveHandle::sealed_ranges_missing_at_start`]; karyos#1376):
    /// one error, whatever their number, with the count of the ranges, the
    /// count of their recordings, and the first [`MISSING_LOGGED`] ranges
    /// named, each as `recording R [start, end) seal record C`, the first
    /// seal record of the range. The handle holds them all. The Archive
    /// started and records; the line is the report, and every start writes
    /// it for as long as a range is missing. It covers a recording
    /// recovered below its seals, which the agent also reports once as an
    /// event that nothing here reads.
    ///
    /// A start that found none logs nothing. As
    /// [`Self::report_chained_at_start`], the first cycle logs it: the
    /// start cannot.
    fn report_missing_at_start(&mut self) {
        let missing = std::mem::take(&mut self.missing_at_start);
        if missing.is_empty() {
            return;
        }
        let ranges: Vec<MissingRange> = missing
            .iter()
            .map(|lost| (lost.recording, lost.start, lost.end, lost.counter))
            .collect();
        let (recordings, listed) = missing_logged(&ranges);
        tracing::error!(
            ranges = ranges.len(),
            recordings,
            listed = %listed,
            "archive recordings have sealed bytes their directory no longer holds: the \
             integrity journal seals these ranges, and the recordings' segment files are \
             gone or the recordings stop below them; the Archive started and records, \
             `karyos-catalog verify` checks the directory, and every start reports this"
        );
    }

    /// Logs, once, the recordings the agent's start could not bring to
    /// their settled state
    /// ([`ArchiveHandle::recordings_unrecovered_at_start`]; karyos#1384,
    /// karyos#1389): one error, whatever their number, with the count of
    /// the recordings and the first [`UNRECOVERED_LOGGED`] named, each as
    /// `recording R <cause>: <error>`, the cause being `settle`, `offload
    /// reconcile` or `purge reconcile`. The handle holds them all. The
    /// Archive started and records; each such recording is left with no
    /// stop written, and every start tries it again and writes the line
    /// for as long as one is left. A step that failed part way leaves
    /// what a crash at that point leaves, which a later start completes.
    /// A file whose immutable attribute a failed offload reconcile could
    /// not put back is named. A repair made while the Archive runs takes
    /// effect at the next start.
    ///
    /// A start that left none logs nothing. As
    /// [`Self::report_chained_at_start`], the first cycle logs it: the
    /// start cannot.
    fn report_unrecovered_at_start(&mut self) {
        let unrecovered = std::mem::take(&mut self.unrecovered_at_start);
        if unrecovered.is_empty() {
            return;
        }
        let (recordings, listed) = unrecovered_logged(&unrecovered);
        tracing::error!(
            recordings,
            listed = %listed,
            "archive recordings the start could not settle or reconcile: each is left with \
             no stop written, and refused where its state is unknown; a step that failed \
             part way leaves what a crash at that point leaves, which a later start \
             completes; a file whose immutable attribute could not be put back is named \
             and stays without it until a start reconciles its recording; the Archive \
             started and records, every start tries each again and \
             reports this, and a repair takes effect at the next start"
        );
    }

    /// Logs, once, what the agent's start sealed at recovery
    /// ([`ArchiveHandle::sealed_at_recovery`]; ADR-0132, karyos#1391):
    /// one warning with the count of the recordings whose tail it sealed,
    /// of the seal records it made and of the bytes they cover, and the
    /// count of the recordings left with an unsealed tail: the directory
    /// did not serve it, or its bytes do not match the checksums the
    /// recording's index holds of them. An earlier run ended without an orderly stop
    /// and left those tails with no seal; the seals made now attest the
    /// bytes as this start found them.
    ///
    /// A start whose time for the sealing was over before it had sealed
    /// them all (`ArchiveOptions::recovery_seal_budget`; karyos#1420) went
    /// on without the rest: the line then counts the recordings it left
    /// and at most their bytes (`left_recordings`, `left_bytes`), which
    /// stay unsealed, and says what the next start does with them
    /// ([`sealed_at_recovery_text`]).
    ///
    /// A start that sealed nothing and left nothing logs nothing. As
    /// [`Self::report_chained_at_start`], the first cycle logs it: the
    /// start cannot.
    fn report_sealed_at_recovery(&mut self) {
        let sealed = std::mem::take(&mut self.sealed_at_recovery);
        if sealed.seals == 0 && sealed.unread == 0 && sealed.left_recordings == 0 {
            return;
        }
        tracing::warn!(
            recordings = sealed.recordings,
            seals = sealed.seals,
            bytes = sealed.bytes,
            unread = sealed.unread,
            left_recordings = sealed.left_recordings,
            left_bytes = sealed.left_bytes,
            "{}",
            sealed_at_recovery_text(&sealed, self.seal_budget)
        );
    }

    /// Logs, once, the stopped recordings the agent's start found with
    /// their sealed ranges ending at a loss they recorded
    /// ([`ArchiveHandle::sealing_stopped_at_start`]; karyos#1380): one
    /// warning, whatever their number, with their count and the first
    /// [`UNSEALED_LOGGED`] named, each as `recording R [sealed, end)
    /// unsealed: it recorded the loss of [from, to)`. The handle holds
    /// them all. Every start writes the line for as long as such a
    /// recording is in the catalog: nothing seals those bytes later.
    ///
    /// A start that found none logs nothing. As
    /// [`Self::report_chained_at_start`], the first cycle logs it: the
    /// start cannot.
    fn report_unsealed_at_start(&mut self) {
        let unsealed = std::mem::take(&mut self.unsealed_at_start);
        if unsealed.is_empty() {
            return;
        }
        tracing::warn!(
            recordings = unsealed.len(),
            listed = %sealing_stops_logged(&unsealed),
            "archive recordings are unsealed from where a loss they recorded stopped their \
             sealing: no seal covers these ranges, which `karyos-catalog verify` reports \
             `unsealed`; the Archive started and records, and every start reports this"
        );
    }

    /// Logs the recordings whose sealing stopped since the last cycle
    /// ([`ArchiveHandle::sealing_stopped`]; karyos#1380): one warning for
    /// those a cycle finds, with their count and the first
    /// [`UNSEALED_LOGGED`] named with the reason: a loss the recording
    /// recorded, which stops the sealing for good; a store that could
    /// not be read, which stops it for this run, the next start sealing
    /// a recording whose store failed as it finds it (ADR-0132); or a
    /// read that failed, which the Archive tries again and may seal.
    fn report_sealing_stopped(&mut self) {
        let agent = self.server.agent();
        let stopped = agent.sealing_stopped();
        if stopped <= self.sealing_stopped {
            return;
        }
        // The count was read first: every stop it counts is kept by now,
        // and one kept since is the next cycle's, with its count.
        let stops = agent.sealing_stops();
        let logged = usize::try_from(self.sealing_stopped).unwrap_or(usize::MAX);
        let counted = usize::try_from(stopped)
            .unwrap_or(usize::MAX)
            .min(stops.len());
        // Past what the handle keeps, the count alone is logged.
        let new = stops.get(logged..counted).unwrap_or_default();
        tracing::warn!(
            recordings = stopped.saturating_sub(self.sealing_stopped),
            listed = %sealing_stops_logged(new),
            "archive sealing stopped for these recordings: the range that was due could \
             not be read from the recording's store, and nothing of the recording past \
             its last seal is sealed; the recording goes on, and `karyos-catalog verify` \
             reports the range `unsealed`. A recorded loss stops the sealing for good; a \
             read that failed is tried again at every seal interval, and the range is \
             sealed if a later read succeeds"
        );
        self.sealing_stopped = stopped;
    }

    /// Logs the head signing's alarm when it changes: records uncovered
    /// past `--archive-anchor-interval` are a warning with the coverage
    /// lag, and their coverage again is logged too (karyos#1031).
    fn report_signing(&mut self) {
        let Some(lag) = self.server.agent().signing_lag() else {
            return;
        };
        if lag.alarm == self.signing_alarm {
            return;
        }
        self.signing_alarm = lag.alarm;
        if lag.alarm {
            tracing::warn!(
                records = lag.records,
                lag_ns = lag.ns,
                pending = lag.pending,
                "signed coverage is behind the anchor interval"
            );
        } else {
            tracing::info!(
                records = lag.records,
                lag_ns = lag.ns,
                "signed coverage is within the anchor interval again"
            );
        }
    }

    /// Logs, once, that the start found no calibration of the declared
    /// trace clock newer than the calibration wait in the calibration
    /// journal ([`stale_trace_feed`]; karyos#1390): one warning with the
    /// clock's domain, the wait and the newest calibration it found, how
    /// long ago its validity began, `none`, or that the journal could not
    /// be read. The trace recording's entries are produced while the
    /// daemon runs, each sealed range waiting at most the calibration wait
    /// for the journal to publish past its records, so a journal fed less
    /// often than the wait gives `no_evidence`; the line names that rule.
    /// It says what the journal held at the start and nothing of later:
    /// a producer that starts after the daemon gets the line too.
    ///
    /// A start that found such a calibration, or declares no trace clock,
    /// logs nothing. As [`Self::report_chained_at_start`], the first cycle
    /// logs it: the start cannot.
    fn report_stale_trace_feed(&mut self) {
        let Some(stale) = self.stale_trace_feed.take() else {
            return;
        };
        tracing::warn!(
            clock_domain = stale.domain,
            calibration_wait_ms = stale.wait_ms,
            newest_calibration = %stale.newest,
            "the calibration journal held no calibration of the trace clock newer than \
             --archive-calibration-wait when karyosd started: each sealed range of the trace \
             recording waits that long for a calibration and a UTC reference made after its \
             records and is then written no_evidence, so the wait must be longer than the \
             interval between the journal's records"
        );
    }

    /// Logs the trace records that only their own uncertainty put out of
    /// session (ADR-0117, point 2; karyos#1377), as the agent reports
    /// them ([`ArchiveHandle::trace_records_past_granularity`]): each
    /// states an uncertainty larger than the granularity
    /// `--archive-trace-clock` declares, so it has no time evidence, and
    /// its entry does not say why. One warning when the first of a
    /// recording is reported, with the recording, the clock domain, the
    /// declared granularity and that record's uncertainty; one more with
    /// the recording's totals once it stopped. Never a line per record,
    /// and nothing for a recording whose records are all in session. A
    /// record is reported when its entry is produced, so once the range
    /// that holds it is sealed and the calibration journal has published
    /// past it, or the calibration wait has passed. The trace recording
    /// is durable at each seal interval ([`trace_sync`]; karyos#1390), so
    /// its records are sealed while the daemon runs, within about two
    /// seal intervals, and the first line is written then, by this
    /// reading in the daemon's cycle. The totals follow the recording's
    /// stop: one asked for over the control streams, which this reading
    /// writes while the daemon runs, or the daemon's own, whose
    /// recordings' totals the reading at its shutdown writes. A cycle
    /// that finds the reports unchanged reads one atomic.
    fn report_trace_past(&mut self) {
        let changes = self.trace_past.changes();
        if changes == self.trace_past_seen {
            return;
        }
        self.trace_past_seen = changes;
        log_trace_past(&self.trace_past.read(), &mut self.trace_past_logged, false);
    }

    /// How much longer than its linger the stop of the boot recordings may
    /// take: the trace recording's calibration wait, which its stop
    /// applies to its last ranges (ADR-0117, point 7).
    #[must_use]
    pub fn stop_wait(&self) -> std::time::Duration {
        self.trace_wait
    }

    /// Runs cycles until the trace publisher has published everything the
    /// trace mirror held when it was called (ADR-0117), or until
    /// `deadline`: the trace recording is stopped after it.
    pub fn drain_trace(&mut self, deadline: Option<std::time::Instant>) {
        let Some(trace) = self.trace.as_mut() else {
            return;
        };
        // Everything the mirror holds now, read and published: the cursor
        // reaches the mirror's end and the queue empties. A read takes at
        // most its budget, so it takes as many cycles as it needs.
        let end = trace.mirror_end();
        let _ = trace.publish();
        let behind =
            |trace: &DaemonTrace| trace.queued() > 0 || end.is_some_and(|end| trace.cursor() < end);
        // An error is logged when it differs from the last one here: the end of
        // the backend comes once.
        let mut last_error = None;
        while self.trace.as_ref().is_some_and(behind)
            && deadline.is_none_or(|deadline| std::time::Instant::now() < deadline)
        {
            if let Err(error) = self.cycle()
                && last_error != Some(error)
            {
                tracing::warn!(%error, "duty cycle error");
                last_error = Some(error);
            }
            std::thread::yield_now();
        }
        // Past the deadline what is unread is a loss, said so.
        if let (Some(trace), Some(end)) = (self.trace.as_mut(), end)
            && trace.cursor() < end
        {
            trace.abandon(end);
        }
        if let Some(trace) = &self.trace {
            let counts = trace.counts();
            tracing::info!(
                published = counts.published,
                losses = counts.losses,
                queued = trace.queued(),
                "trace mirror published"
            );
        }
    }

    /// Asks the agent, through the control path, to stop the recordings
    /// the daemon started at boot; [`Self::stopping`] says while it waits.
    pub fn stop_recordings(&mut self) {
        // The requester keeps its handles while a recording of its own may
        // need a stop (`release_idle_requester`).
        for recording in std::mem::take(&mut self.requester.started) {
            self.requester.ask(Asked::Stop(recording), "karyos:ipc");
        }
    }

    /// Whether a request of the daemon's own waits for its answer.
    #[must_use]
    pub fn stopping(&self) -> bool {
        !self.requester.waiting.is_empty()
    }

    /// Stops the agent, finishes every replay that ended, and hands the
    /// driver back.
    #[must_use]
    pub fn shutdown(self) -> EmbeddedDriver<SharedTerms, B> {
        let replications = self.replications;
        let replicas = self.replicas;
        let (mut host, stopped) = self.server.shutdown_into_host();
        let streams = replications.streams().to_vec();
        replications.shutdown(host.driver_mut());
        replicas.shutdown(host.driver_mut());
        for stream in streams {
            let _ = host.driver_mut().remove_stream(stream);
        }
        if let Err(error) = stopped {
            tracing::warn!(?error, "archive agent shutdown error");
        }
        // The totals no cycle logged: of a trace recording the agent's own
        // shutdown stopped, or one whose production ended before its stop.
        let mut logged = self.trace_past_logged;
        log_trace_past(&self.trace_past.read(), &mut logged, true);
        // The replays that ended are finished now, past their linger or not.
        host.inner.finish_all_ended();
        host.inner.into_driver()
    }

    /// Drops the requester's handles while nothing of its own waits and no
    /// recording of its own may need a stop: an idle reader never holds
    /// the response stream.
    fn release_idle_requester(&mut self) {
        if self.requester.waiting.is_empty() && self.requester.started.is_empty() {
            self.requester.requests = None;
            self.requester.responses = None;
        }
    }
}

/// Starts the agent in `options.dir` as `options` configure it: the
/// time evidence entries' directory, the trust file, the agent itself,
/// which reports once its catalog and journals are durable, then its
/// calibration source and the trace recording it starts next, `declared`
/// its clock. Everything here waits for the disk or for the agent, and
/// nothing needs the driver: [`DaemonArchive::start`] runs it on a thread
/// of its own. With the agent it returns what the calibration journal
/// held for the declared clock, when that is nothing newer than the
/// calibration wait ([`stale_trace_feed`]).
///
/// # Errors
///
/// [`ArchiveStartError::Agent`].
fn start_agent(
    options: &ArchiveOptions,
    declared: Option<karyos_archive::integrity::time_producer::EventClock>,
    progress: StartProgress,
    after: &AfterStart,
) -> Result<(ArchiveHandle, Option<StaleTraceFeed>), ArchiveStartError> {
    if options.time_evidence {
        let entries = karyos_archive::integrity::time_evidence::entries_dir(&options.dir);
        std::fs::create_dir_all(&entries)
            .map_err(|error| ArchiveStartError::Agent(format!("{}: {error}", entries.display())))?;
    }
    let config = AgentConfig::default()
        .with_seal_interval(Some(options.seal_interval))
        .with_copy_location(options.copy_location)
        .with_retention_policy(options.retention)
        // A clean shutdown waits for the last heads' signatures, so
        // the final range gets its evidence.
        .with_shutdown_signing_wait(SHUTDOWN_SIGNING_WAIT)
        // The start stops sealing what earlier runs left unsealed when
        // its time for that is over, and goes on (karyos#1420).
        .with_recovery_seal_budget(options.recovery_seal_budget);
    let signing = match &options.signer {
        None => None,
        Some(signer) => Some(signing(options, signer)?),
    };
    let agent = ArchiveHandle::spawn_observed(StdDisk, &options.dir, config, signing, progress)
        .map_err(|error| ArchiveStartError::Agent(format!("{error:?}")))?;
    if let Some(source) = configured_calibration_source(options) {
        after.set(SETTING_CALIBRATION_SOURCE);
        agent
            .set_calibration_source(source)
            .map_err(|error| ArchiveStartError::Agent(format!("{error:?}")))?;
    }
    // The trace recording the boot recordings start is declared
    // before it is asked for (ADR-0117, point 9: one per run).
    if let (Some(trace), Some(clock)) = (&options.trace, declared) {
        after.set(DECLARING_TRACE_RECORDING);
        agent
            .declare_trace_recording(karyos_archive::agent::TraceRecording::new(
                trace.stream_id,
                trace.session_id,
                b"karyos:ipc".to_vec(),
                clock,
                trace.calibration_wait,
            ))
            .map_err(|error| ArchiveStartError::Agent(format!("--archive-trace-clock: {error}")))?;
    }
    if options.trace.is_some() && declared.is_some() && options.calibration_journal.is_some() {
        after.set(READING_CALIBRATION_JOURNAL);
    }
    Ok((agent, stale_trace_feed(options, declared.as_ref())))
}

/// The step of [`start_agent`] under way after the agent's own start has
/// returned, for the startup deadline's line (karyos#1422; ADR-0134,
/// decision 6): set as each begins, `None` until then. Those steps wait
/// for the agent or for the disk too, and the agent's last step is over.
#[derive(Debug, Clone, Default)]
struct AfterStart(std::sync::Arc<std::sync::Mutex<Option<&'static str>>>);

impl AfterStart {
    fn set(&self, step: &'static str) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(step);
    }

    fn step(&self) -> Option<&'static str> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// [`AfterStart`]: the agent takes the calibration source.
const SETTING_CALIBRATION_SOURCE: &str =
    "the setting of the calibration source, after the Archive's start";

/// [`AfterStart`]: the agent takes the trace recording's declaration.
const DECLARING_TRACE_RECORDING: &str =
    "the declaration of the trace recording, after the Archive's start";

/// [`AfterStart`]: the daemon reads the calibration journal for the
/// declared clock's newest calibration ([`stale_trace_feed`]).
const READING_CALIBRATION_JOURNAL: &str =
    "the read of the calibration journal, after the Archive's start";

/// The trace recording's sync policy (karyos#1390): durable at each seal
/// interval. The Archive seals what is durable, and a seal is what gives
/// a range its time evidence entries and, with them, the warnings of the
/// records past the declared granularity (karyos#1377). A recording that
/// is durable per segment has neither before its first segment of 128 MiB
/// ends or it stops; durable at each `seal_interval`, a trace record is
/// sealed within about two of them while the daemon runs. The interval
/// is the seal interval: the trace recording has no option of its own
/// for it. It is the policy of a `--record` that names none
/// ([`crate::args::seal_interval_sync`]; karyos#1409).
fn trace_sync(seal_interval: std::time::Duration) -> karyos_archive::segment::SyncPolicy {
    crate::args::seal_interval_sync(seal_interval)
}

/// What a start found in the calibration journal for the declared trace
/// clock, when that is nothing newer than the calibration wait
/// (karyos#1390).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StaleTraceFeed {
    /// The declared clock's domain.
    domain: u64,
    /// The calibration wait, in ms.
    wait_ms: u64,
    /// The newest calibration of the clock: how long ago its validity
    /// began, `none`, or that the journal could not be read.
    newest: String,
}

/// How recent the newest calibration of a clock is among a calibration
/// journal's records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TraceFeed {
    /// Its validity began within the wait.
    Fresh,
    /// Its validity began this long ago, in ns: longer than the wait.
    Stale(u64),
    /// The records hold no calibration of the clock.
    Empty,
}

/// How recent the newest calibration from `clock` is in `records`, a
/// calibration journal's, at `now`, a time of that clock in ns
/// (`CLOCK_MONOTONIC` for the trace clock): [`TraceFeed::Fresh`] when its
/// validity began within `wait` before `now`. Records of another clock,
/// UTC reference records and records that do not decode count for
/// nothing.
fn trace_feed(
    records: &[[u64; karyos_trace::clocks::CALIBRATION_WORDS]],
    clock: &karyos_archive::integrity::time_producer::EventClock,
    now: u64,
    wait: std::time::Duration,
) -> TraceFeed {
    use karyos_trace::clocks::record::ClockRecord;

    let [low, high, journal, domain, epoch] = clock.clock;
    let declared = karyos_trace::clocks::ClockKey {
        observer: karyos_trace::journal::ObserverId {
            driver: [low, high],
            journal,
        },
        domain,
        epoch,
    };
    let newest = records
        .iter()
        .filter_map(|words| match ClockRecord::decode(words) {
            Ok(ClockRecord::Calibration(calibration)) if calibration.from == declared => {
                Some(calibration.valid_from)
            }
            _ => None,
        })
        .max();
    let wait = u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX);
    match newest.map(|began| now.saturating_sub(began)) {
        Some(age) if age <= wait => TraceFeed::Fresh,
        Some(age) => TraceFeed::Stale(age),
        None => TraceFeed::Empty,
    }
}

/// What the calibration journal `options` name holds for `declared`, the
/// trace recording's clock, when that is nothing newer than the
/// calibration wait (karyos#1390): read once, here, at the start. `None`
/// when it holds a calibration of the clock whose validity began within
/// the wait, and without a declared clock or a journal.
///
/// The trace recording's entries are produced while the daemon runs:
/// each sealed range waits at most the calibration wait for the journal
/// to publish past its records, a calibration of the declared clock and
/// a UTC reference whose validities begin after them, and is then
/// written `no_evidence` (ADR-0117, points 6 and 7). A journal fed less
/// often than the wait therefore gives `no_evidence` for most ranges,
/// and a journal with nothing that recent at a start is the sign of it
/// the daemon can see. A journal that cannot be read is reported as
/// such: nothing is proven from it either.
fn stale_trace_feed(
    options: &ArchiveOptions,
    declared: Option<&karyos_archive::integrity::time_producer::EventClock>,
) -> Option<StaleTraceFeed> {
    let (trace, clock, journal) = (
        options.trace.as_ref()?,
        declared?,
        options.calibration_journal.as_deref()?,
    );
    let read = karyos_archive::integrity::calibration_journal::read(StdDisk, journal);
    let now = karyos_sys::host_clock::host_monotonic_ns();
    let newest = match read {
        Err(error) => format!("the journal could not be read: {error:?}"),
        Ok(read) => match trace_feed(&read.records, clock, now, trace.calibration_wait) {
            TraceFeed::Fresh => return None,
            TraceFeed::Stale(age) => format!("{} ms ago", age / 1_000_000),
            TraceFeed::Empty => "none".to_owned(),
        },
    };
    let [.., domain, _] = clock.clock;
    Some(StaleTraceFeed {
        domain,
        wait_ms: u64::try_from(trace.calibration_wait.as_millis()).unwrap_or(u64::MAX),
        newest,
    })
}

/// The recordings one conflict line lists at most (karyos#1365).
const CONFLICTS_LOGGED: usize = 32;

/// The missing sealed ranges one line names at most (karyos#1376).
const MISSING_LOGGED: usize = 8;

/// A missing sealed range: its recording, start, end and first seal
/// record.
type MissingRange = (u64, u64, u64, u64);

/// The recordings one line of recordings the start could not settle or
/// reconcile names at most (karyos#1384).
const UNRECOVERED_LOGGED: usize = 8;

/// What the line of recordings the start could not settle or reconcile
/// says of `unrecovered`, which is in order of recording: how many
/// recordings they are, and the first [`UNRECOVERED_LOGGED`] entries, each
/// as `recording R <cause>: <error>`.
fn unrecovered_logged(unrecovered: &[karyos_archive::agent::Unrecovered]) -> (usize, String) {
    use std::fmt::Write as _;

    let mut recordings = 0_usize;
    let mut last = None;
    let mut listed = String::new();
    for (index, one) in unrecovered.iter().enumerate() {
        if last != Some(one.recording) {
            recordings = recordings.saturating_add(1);
            last = Some(one.recording);
        }
        if index < UNRECOVERED_LOGGED {
            if index > 0 {
                listed.push_str("; ");
            }
            // Writing to a `String` does not fail.
            let _ = write!(
                listed,
                "recording {} {}: {}",
                one.recording,
                one.cause.word(),
                one.error
            );
        }
    }
    (recordings, listed)
}

/// The recordings one line of stopped sealing names at most
/// (karyos#1380).
const UNSEALED_LOGGED: usize = 8;

/// What a line of stopped sealing says of `stops`: the first
/// [`UNSEALED_LOGGED`] of them, each as `recording R [sealed, end)
/// unsealed: ` and its reason: `it recorded the loss of [from, to)`,
/// `a read of its store failed, and is tried again at every seal
/// interval` for a recording that goes on, or `its store could not be
/// read` for one that ended so.
fn sealing_stops_logged(stops: &[SealingStopped]) -> String {
    use std::fmt::Write as _;

    let mut listed = String::new();
    for (index, stopped) in stops.iter().take(UNSEALED_LOGGED).enumerate() {
        if index > 0 {
            listed.push_str("; ");
        }
        // Writing to a `String` does not fail.
        let _ = write!(
            listed,
            "recording {} [{}, {}) unsealed: ",
            stopped.recording, stopped.sealed, stopped.end
        );
        let _ = match stopped.reason {
            SealingStop::RecordedLoss { from, to } => {
                write!(listed, "it recorded the loss of [{from}, {to})")
            }
            SealingStop::ReadFailed => write!(
                listed,
                "a read of its store failed, and is tried again at every seal interval"
            ),
            _ => write!(listed, "its store could not be read"),
        };
    }
    listed
}

/// What the line of missing sealed ranges says of `missing`, which is in
/// order of recording: how many recordings they are of, and the first
/// [`MISSING_LOGGED`] of them, each as `recording R [start, end) seal
/// record C`.
fn missing_logged(missing: &[MissingRange]) -> (usize, String) {
    use std::fmt::Write as _;

    let mut recordings = 0_usize;
    let mut last = None;
    let mut listed = String::new();
    for (index, &(recording, start, end, counter)) in missing.iter().enumerate() {
        if last != Some(recording) {
            recordings = recordings.saturating_add(1);
            last = Some(recording);
        }
        if index < MISSING_LOGGED {
            if index > 0 {
                listed.push_str("; ");
            }
            // Writing to a `String` does not fail.
            let _ = write!(
                listed,
                "recording {recording} [{start}, {end}) seal record {counter}"
            );
        }
    }
    (recordings, listed)
}

/// The recordings a conflict line lists: the first [`CONFLICTS_LOGGED`].
fn conflicts_logged(recordings: &[u64]) -> &[u64] {
    recordings.get(..CONFLICTS_LOGGED).unwrap_or(recordings)
}

/// Which lines a report of trace records past the declared granularity
/// is due (karyos#1377), `logged` holding each recording already logged
/// with whether its totals are: the first occurrence, once per
/// recording, and the totals, once, when the recording has `stopped` or
/// at the `last` reading, the daemon's shutdown.
fn trace_past_due(
    recording: u64,
    stopped: bool,
    last: bool,
    logged: &mut Vec<(u64, bool)>,
) -> (bool, bool) {
    let first = logged.iter().all(|(known, _)| *known != recording);
    if first {
        logged.push((recording, false));
    }
    let totals = logged
        .iter_mut()
        .find(|(known, _)| *known == recording)
        .is_some_and(|(_, totalled)| (stopped || last) && !std::mem::replace(totalled, true));
    (first, totals)
}

/// Logs what `reports` are due by [`trace_past_due`].
fn log_trace_past(
    reports: &[karyos_archive::agent::TracePastGranularity],
    logged: &mut Vec<(u64, bool)>,
    last: bool,
) {
    for report in reports {
        let (first, totals) = trace_past_due(report.recording, report.stopped, last, logged);
        if first {
            tracing::warn!(
                recording = report.recording,
                clock_domain = report.domain,
                granularity_ns = report.granularity,
                uncertainty_ns = report.first,
                "trace record past the declared granularity: it states a larger uncertainty \
                 than --archive-trace-clock declares, so it is out of session and has no time \
                 evidence; the recording's totals are logged when it stops"
            );
        }
        if totals {
            tracing::warn!(
                recording = report.recording,
                clock_domain = report.domain,
                granularity_ns = report.granularity,
                records = report.records,
                largest_uncertainty_ns = report.largest,
                stopped = report.stopped,
                "trace records past the declared granularity, totals: each is out of session \
                 and has no time evidence"
            );
        }
    }
}

/// Runs `start` on a thread of its own ([`START_THREAD`]) and `serve` on
/// the calling thread, with `driver`, until `start` has returned; returns
/// what it returned. `serve` runs at least once, and the driver is never
/// shared: only the calling thread touches it.
///
/// When `serve` answers [`ControlFlow::Break`] this returns at once and
/// does not wait for `start`: its thread goes on alone, and what `start`
/// returns is dropped on it. That is why `start` borrows nothing.
///
/// # Errors
///
/// [`ArchiveStartError::Abandoned`] when `serve` ended the wait, with
/// what `during` says the start was doing then;
/// [`ArchiveStartError::Agent`] when the thread cannot be created, or when
/// `start` panicked.
fn serving_while<B: Backend, T: Send + 'static>(
    driver: &mut EmbeddedDriver<SharedTerms, B>,
    mut serve: impl FnMut(&mut EmbeddedDriver<SharedTerms, B>) -> ControlFlow<()>,
    start: impl FnOnce() -> T + Send + 'static,
    during: impl Fn() -> String,
) -> Result<T, ArchiveStartError> {
    let (done, result) = std::sync::mpsc::sync_channel(1);
    let started = std::thread::Builder::new()
        .name(START_THREAD.to_owned())
        .spawn(move || {
            // Nobody waits any more once the caller has ended the start.
            let _ = done.send(start());
        })
        .map_err(|error| ArchiveStartError::Agent(format!("start thread: {error}")))?;
    loop {
        if serve(driver).is_break() {
            // The thread is not joined: it may wait for the disk for good.
            return Err(ArchiveStartError::Abandoned { during: during() });
        }
        match result.try_recv() {
            Ok(value) => {
                let _ = started.join();
                return Ok(value);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err(ArchiveStartError::Agent(
                    "the start thread panicked".to_owned(),
                ));
            }
        }
    }
}

/// The trace stream's self message (ADR-0117, point 1): the namespace word
/// the driver writes for a journal in its own time namespace (T2's
/// [`TimeNamespace::Same`]), the namespace's inode when readable, and the
/// clock the trace recording declares (all zero when none).
///
/// [`TimeNamespace::Same`]: karyos_sys::trace_mirror::TimeNamespace::Same
///
/// # Errors
///
/// None: the declared clock was derived before.
fn trace_self(
    _options: &ArchiveOptions,
    declared: Option<&karyos_archive::integrity::time_producer::EventClock>,
) -> Result<karyos_trace::stream::DriverSelf, ArchiveStartError> {
    let namespace_inode = karyos_sys::host_clock::time_identity().map_or(0, |(_, inode)| inode);
    Ok(karyos_trace::stream::DriverSelf {
        namespace: karyos_sys::trace_mirror::TimeNamespace::Same.code(),
        namespace_inode,
        clock: declared.map_or([0; 5], |declared| declared.clock),
        granularity: declared.map_or(0, |declared| declared.granularity),
    })
}

/// The trace recording's declared clock (`--archive-trace-clock`,
/// ADR-0117 points 2 and 3): `[0, 0, 0, domain, epoch]`, the epoch
/// [`boot_epoch`] of this process's boot and time namespace, the same
/// derivation `karyos-tools calibrate --epoch boot` makes; `None` without
/// the option.
///
/// [`boot_epoch`]: karyos_archive::integrity::time_producer::boot_epoch
///
/// # Errors
///
/// [`ArchiveStartError::Agent`] when the boot id or the time namespace
/// cannot be read: the option is refused at start.
fn declared_trace_clock(
    options: &ArchiveOptions,
) -> Result<Option<karyos_archive::integrity::time_producer::EventClock>, ArchiveStartError> {
    declared_trace_clock_of(options, karyos_sys::host_clock::time_identity())
}

/// [`declared_trace_clock`] from `identity`, the boot id and time
/// namespace inode as read.
fn declared_trace_clock_of(
    options: &ArchiveOptions,
    identity: std::io::Result<([u8; 36], u64)>,
) -> Result<Option<karyos_archive::integrity::time_producer::EventClock>, ArchiveStartError> {
    let Some(clock) = options.trace.and_then(|trace| trace.clock) else {
        return Ok(None);
    };
    let (boot, namespace) = identity.map_err(|error| {
        ArchiveStartError::Agent(format!(
            "--archive-trace-clock: the boot id or the time namespace is unreadable: {error}"
        ))
    })?;
    let epoch = karyos_archive::integrity::time_producer::boot_epoch(&boot, namespace);
    Ok(Some(karyos_archive::integrity::time_producer::EventClock {
        clock: [0, 0, 0, clock.domain, epoch],
        granularity: clock.granularity,
    }))
}

/// A control stream's configuration from the daemon's term settings.
/// The configurations of the Archive's requests and responses control
/// streams, and of its retention state stream when configured (ADR-0101),
/// as [`DaemonArchive::start`] adds them; the sizing report counts the
/// same.
///
/// # Errors
///
/// [`ArchiveStartError::Stream`] for term settings a stream refuses.
pub(crate) fn control_configs(
    terms: &TermOptions,
    options: &ArchiveOptions,
) -> Result<Vec<StreamConfig>, ArchiveStartError> {
    let control = |stream_id| StreamOption {
        stream_id,
        session_id: 0,
        allow_unconnected: false,
        lanes: 1,
    };
    let mut requests = control_config(terms, control(options.requests))?;
    requests.buffer.max_reserved = REQUEST_MAX_RESERVED;
    // A concurrent stream holds a spare slot per publisher beyond the
    // cleaning headroom.
    requests.buffer.spare_slots = REQUEST_SPARE_SLOTS;
    requests.buffer.publication = PublicationMode::Concurrent {
        publishers: REQUEST_PUBLISHERS,
        // A control stream's few small requests: the lock-free
        // fallback's cost does not matter (ADR-0012).
        allow_non_lse: true,
    };
    let mut responses = control_config(terms, control(options.responses))?;
    // An answer nobody reads is not held.
    responses.allow_unconnected = true;
    responses.buffer.max_subscribers = RESPONSE_READERS;
    responses.buffer.spare_slots = RESPONSE_SPARE_SLOTS;
    let mut configs = vec![requests, responses];
    // The retention state stream is configured as the response stream: an
    // answer nobody reads is not held.
    if let Some(stream_id) = options.retention_responses {
        let mut state = control_config(terms, control(stream_id))?;
        state.allow_unconnected = true;
        state.buffer.max_subscribers = RESPONSE_READERS;
        state.buffer.spare_slots = RESPONSE_SPARE_SLOTS;
        configs.push(state);
    }
    Ok(configs)
}

fn control_config(
    terms: &TermOptions,
    stream: StreamOption,
) -> Result<StreamConfig, ArchiveStartError> {
    crate::daemon::stream_config(terms, stream)
        .map_err(|_| ArchiveStartError::Stream(DriverError::InvalidConfig))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    /// karyos#1420: the sealing's warning says that the next start goes on
    /// only when the start kept seals of the recording its time was over
    /// at; when it kept none of that one, though it kept seals of others,
    /// it names it, says that the next start begins it again, and that only
    /// a --startup-timeout leaving room to read its index files and seal a
    /// range gets past it. A start that left nothing says neither.
    #[test]
    fn the_sealing_warning_says_what_the_next_start_does_with_what_is_left() {
        let budget = Some(std::time::Duration::from_secs(15));
        let mut sealed = SealedAtRecovery::default();
        sealed.recordings = 1;
        sealed.seals = 2;
        sealed.bytes = 8192;
        let all = sealed_at_recovery_text(&sealed, budget);
        assert!(
            all.ends_with("they stay unsealed, as `karyos-catalog verify` reports them"),
            "{all}"
        );

        sealed.left_recordings = 2;
        sealed.left_bytes = 4096;
        sealed.over_at = Some(7);
        sealed.over_at_seals = 1;
        let kept = sealed_at_recovery_text(&sealed, budget);
        assert!(
            kept.ends_with(
                "reports them; this start's time for the sealing, 15s, was over at recording 7 \
                 after it kept seals of it, and the next start reads its index files again \
                 and goes on from where they end, if its time leaves room for that read and \
                 a range"
            ),
            "{kept}"
        );

        // Seals of another recording kept, none of this one.
        sealed.over_at_seals = 0;
        let none = sealed_at_recovery_text(&sealed, budget);
        assert!(
            none.ends_with(
                "reports them; this start's time for the sealing, 15s, was over at recording 7 \
                 before it kept any seal of it, so the next start begins it again, reading its \
                 index files again, and a start that reaches it as late stops there again: \
                 only a start whose --startup-timeout leaves room to read its index files and \
                 seal a range of it gets past it"
            ),
            "{none}"
        );
        assert!(!none.contains("goes on"), "{none}");
        sealed.recordings = 0;
        sealed.seals = 0;
        sealed.bytes = 0;
        assert_eq!(sealed_at_recovery_text(&sealed, budget), none);
    }

    /// A host over an IPC driver whose admission socket is in `dir`.
    fn host(dir: &std::path::Path, archive: &std::path::Path, min_free: u64) -> DaemonHost {
        let mut options = crate::args::Options::new(dir.to_path_buf());
        options.terms.term_length = karyos_sys::sizing::MIN_TERM_LENGTH;
        let driver = EmbeddedDriver::with_ipc(
            options.driver,
            crate::daemon::ipc_config(&options.admission),
            Box::new(karyos_driver::SystemClock::new()),
        )
        .unwrap();
        DaemonHost {
            inner: DriverHost::new(driver),
            dir: archive.to_path_buf(),
            min_free,
            retention: None,
        }
    }

    fn start(correlation_id: u64) -> StartRecording<'static> {
        StartRecording {
            correlation_id,
            stream_id: 7,
            session_id: 1,
            mode: Mode::Required,
            sync_policy: karyos_archive::segment::SyncPolicy::PerSegment,
            segment_length: 0,
            channel: "karyos:ipc",
        }
    }

    /// karyos#1356: while a start runs on its own thread, the driver is
    /// served on the calling thread, which alone touches it, until the
    /// start has returned, and at least once; a start that panicked is an
    /// error of the Archive's start. karyos#1355: when the serving ends
    /// the wait, the call returns at once and does not wait for the start.
    #[test]
    fn the_driver_is_served_on_its_own_thread_while_the_start_runs() {
        let base = std::env::temp_dir();
        let dir = base.join(format!("karyosd-serving-while-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut host = host(&dir, &base, 0);
        let owner = std::thread::current().id();

        // The start waits until the driver was served three times. What
        // each cycle saw is kept and asserted once the start has returned.
        let (served, wait) = std::sync::mpsc::channel();
        let mut cycles = Vec::new();
        let name = serving_while(
            host.driver_mut(),
            |driver| {
                cycles.push((std::thread::current().id(), driver.do_work().is_ok()));
                if cycles.len() == 3 {
                    let _ = served.send(());
                }
                ControlFlow::Continue(())
            },
            move || {
                let _ = wait.recv();
                std::thread::current().name().map(str::to_owned)
            },
            String::new,
        )
        .unwrap();
        assert_eq!(name.as_deref(), Some(START_THREAD));
        assert!(cycles.len() >= 3, "{cycles:?}");
        assert!(
            cycles.iter().all(|cycle| *cycle == (owner, true)),
            "{owner:?}: {cycles:?}"
        );

        // A start that returns at once: the driver is still served once.
        let mut cycles = 0_u32;
        serving_while(
            host.driver_mut(),
            |_| {
                cycles += 1;
                ControlFlow::Continue(())
            },
            || (),
            String::new,
        )
        .unwrap();
        assert!(cycles >= 1);

        // A start that never ends while the call lasts: the second cycle
        // ends the wait, and the call returns without the start, which is
        // still waiting. It ends when the test lets it, on its own thread.
        let (let_go, held) = std::sync::mpsc::channel::<()>();
        let (ended, has_ended) = std::sync::mpsc::channel();
        let mut cycles = 0_u32;
        let abandoned = serving_while(
            host.driver_mut(),
            |_| {
                cycles += 1;
                if cycles == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
            move || {
                let _ = held.recv();
                let _ = ended.send(std::thread::current().name().map(str::to_owned));
            },
            || "the test's step".to_owned(),
        );
        assert_eq!(
            abandoned,
            Err(ArchiveStartError::Abandoned {
                during: "the test's step".to_owned()
            })
        );
        assert_eq!(cycles, 2);
        assert_eq!(
            has_ended.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        );
        drop(let_go);
        assert_eq!(
            has_ended
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap()
                .as_deref(),
            Some(START_THREAD)
        );

        // A start that panics.
        let panicked = serving_while(
            host.driver_mut(),
            |_| ControlFlow::Continue(()),
            || -> u8 { panic!("the start") },
            String::new,
        );
        assert_eq!(
            panicked,
            Err(ArchiveStartError::Agent(
                "the start thread panicked".to_owned()
            ))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// H3: a recording is refused while the archive's file system is below
    /// the floor, before the host opens anything; at or above it the
    /// request reaches the production host.
    #[test]
    fn a_recording_below_the_free_space_floor_is_refused() {
        let base = std::env::temp_dir();
        let dir = base.join(format!("karyosd-floor-{}", std::process::id()));
        let archive = base.join(format!("karyosd-floor-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&archive).unwrap();
        let mut full = host(&dir, &archive, u64::MAX);
        let Err(HostRefusal(reason)) = full.open_recording(&start(1)) else {
            panic!("a recording opened below the floor");
        };
        assert!(reason.contains("below the archive's floor"), "{reason}");
        drop(full);
        let _ = std::fs::remove_dir_all(&dir);
        let mut room = host(&dir, &archive, 0);
        let refused = room.open_recording(&start(2)).err();
        assert!(
            refused.is_none_or(|HostRefusal(reason)| !reason.contains("floor")),
            "the floor refused a request with room"
        );
        drop(room);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&archive);
    }

    /// ADR-0117 point 3: the trace clock's epoch is the boot and
    /// namespace's; an unreadable identity refuses the option at start,
    /// and without the option nothing is read.
    #[test]
    fn the_trace_clock_is_refused_when_the_identity_is_unreadable() {
        let mut archive = crate::args::ArchiveOptions {
            dir: "a".into(),
            requests: 1,
            responses: 2,
            retention_responses: None,
            records: Vec::new(),
            min_free: 0,
            seal_interval: crate::args::DEFAULT_ARCHIVE_SEAL_INTERVAL,
            anchor_interval: std::time::Duration::from_secs(1),
            signer: None,
            copy_location: None,
            retention: None,
            time_evidence: true,
            calibration_journal: Some("j".into()),
            replications: Vec::new(),
            replicas: Vec::new(),
            trusted_network: false,
            trace: None,
            time_requirements: Vec::new(),
            recovery_seal_budget: None,
        };
        let unreadable = || Err(std::io::ErrorKind::NotFound.into());
        assert_eq!(declared_trace_clock_of(&archive, unreadable()), Ok(None));
        archive.trace = Some(crate::args::TraceRecordOption {
            stream_id: 40,
            session_id: 1,
            clock: Some(crate::args::TraceClockOption {
                domain: 5,
                granularity: 1000,
            }),
            calibration_wait: std::time::Duration::ZERO,
        });
        let Err(ArchiveStartError::Agent(why)) = declared_trace_clock_of(&archive, unreadable())
        else {
            panic!("an unreadable identity was accepted");
        };
        assert!(why.contains("unreadable"), "{why}");
        let boot = *b"0e0b5b5e-2d0d-4d4e-9c3a-6b1f5e8a7c21";
        let clock = |inode| {
            declared_trace_clock_of(&archive, Ok((boot, inode)))
                .unwrap()
                .unwrap()
        };
        let [.., domain, epoch] = clock(1).clock;
        assert_eq!(domain, 5);
        assert_eq!(
            epoch,
            karyos_archive::integrity::time_producer::boot_epoch(&boot, 1)
        );
        assert_ne!(clock(1).clock, clock(2).clock);
        assert_eq!(clock(1).granularity, 1000);
    }

    /// karyos#1390: the trace recording is durable at the seal interval,
    /// whatever that is, and never by an interval of zero, which the
    /// control path refuses.
    #[test]
    fn the_trace_recording_syncs_at_the_seal_interval() {
        use karyos_archive::segment::SyncPolicy;
        use std::time::Duration;

        assert_eq!(
            trace_sync(crate::args::DEFAULT_ARCHIVE_SEAL_INTERVAL),
            SyncPolicy::Every {
                interval_ns: 1_000_000_000
            }
        );
        assert_eq!(
            trace_sync(Duration::from_millis(200)),
            SyncPolicy::Every {
                interval_ns: 200_000_000
            }
        );
        assert_eq!(
            trace_sync(Duration::ZERO),
            SyncPolicy::Every { interval_ns: 1 }
        );
        assert_eq!(
            trace_sync(Duration::MAX),
            SyncPolicy::Every {
                interval_ns: u64::MAX
            }
        );
    }

    /// karyos#1390: the calibration feed of the declared trace clock is
    /// fresh when the journal's records hold a calibration from that very
    /// clock whose validity began within the wait; the newest one decides,
    /// and a calibration of another clock, a UTC reference record and a
    /// record that does not decode count for nothing.
    #[test]
    fn a_trace_feed_is_fresh_by_its_newest_calibration_of_the_declared_clock() {
        use karyos_archive::integrity::time_producer::EventClock;
        use karyos_trace::clocks::{Calibration, ClockKey};
        use karyos_trace::journal::ObserverId;
        use std::time::Duration;

        const SECOND: u64 = 1_000_000_000;
        let key = |domain, epoch| ClockKey {
            observer: ObserverId {
                driver: [0, 0],
                journal: 0,
            },
            domain,
            epoch,
        };
        let calibration = |from: ClockKey, valid_from: u64| {
            Calibration {
                from,
                to: key(1, 0),
                reference: valid_from,
                offset: 0,
                offset_uncertainty: 0,
                drift: 0,
                drift_uncertainty: 0,
                valid_from,
                valid_to: valid_from + SECOND,
            }
            .encode()
            .unwrap()
        };
        let declared = EventClock {
            clock: [0, 0, 0, 5, 77],
            granularity: 1000,
        };
        let (now, wait) = (100 * SECOND, Duration::from_secs(10));
        let feed = |records: &[[u64; 18]]| trace_feed(records, &declared, now, wait);

        assert_eq!(feed(&[]), TraceFeed::Empty);
        // Another epoch, another domain: not the declared clock's.
        let (other_epoch, other_domain) = (
            calibration(key(5, 78), 99 * SECOND),
            calibration(key(6, 77), 99 * SECOND),
        );
        assert_eq!(feed(&[other_epoch, other_domain]), TraceFeed::Empty);
        // A record of no known type, and one of a known type that is
        // refused, beside nothing else.
        let mut refused = calibration(key(5, 77), 99 * SECOND);
        refused[0] |= 1 << 8;
        assert_eq!(feed(&[[0xFF; 18], refused]), TraceFeed::Empty);
        // The declared clock's, begun exactly the wait ago: fresh.
        let at_the_wait = calibration(key(5, 77), 90 * SECOND);
        assert_eq!(feed(&[at_the_wait]), TraceFeed::Fresh);
        // One nanosecond older: stale, with its age.
        let older = calibration(key(5, 77), 90 * SECOND - 1);
        assert_eq!(feed(&[older]), TraceFeed::Stale(10 * SECOND + 1));
        // The newest decides, wherever it is among the records.
        assert_eq!(feed(&[at_the_wait, older]), TraceFeed::Fresh);
        assert_eq!(feed(&[older, at_the_wait, other_epoch]), TraceFeed::Fresh);
        // One that begins after now is fresh.
        assert_eq!(
            feed(&[calibration(key(5, 77), 101 * SECOND)]),
            TraceFeed::Fresh
        );
        // A wait of zero: only a calibration that begins at now or later.
        assert_eq!(
            trace_feed(&[at_the_wait], &declared, now, Duration::ZERO),
            TraceFeed::Stale(10 * SECOND)
        );
    }

    /// karyos#1377: a recording's first record past the declared
    /// granularity is due one line, its totals one more once it stopped
    /// or at the daemon's last reading, and no report is due either twice.
    #[test]
    fn a_recording_past_the_granularity_is_due_two_lines() {
        let mut logged = Vec::new();
        assert_eq!(trace_past_due(4, false, false, &mut logged), (true, false));
        // More of its records, still running: nothing.
        assert_eq!(trace_past_due(4, false, false, &mut logged), (false, false));
        assert_eq!(trace_past_due(4, true, false, &mut logged), (false, true));
        assert_eq!(trace_past_due(4, true, false, &mut logged), (false, false));
        assert_eq!(trace_past_due(4, true, true, &mut logged), (false, false));
        // One first reported when already stopped: both at once.
        assert_eq!(trace_past_due(9, true, false, &mut logged), (true, true));
        // One never marked stopped: its totals at the last reading.
        assert_eq!(trace_past_due(11, false, false, &mut logged), (true, false));
        assert_eq!(trace_past_due(11, false, true, &mut logged), (false, true));
        assert_eq!(logged, [(4, true), (9, true), (11, true)]);
    }

    /// A conflict line lists the first recordings, [`CONFLICTS_LOGGED`]
    /// at most, in the order given.
    #[test]
    fn a_conflict_line_lists_at_most_its_cap_of_recordings() {
        let recordings: Vec<u64> = (1..=40).collect();
        assert_eq!(CONFLICTS_LOGGED, 32);
        assert_eq!(conflicts_logged(&recordings), &recordings[..32]);
        assert_eq!(conflicts_logged(&recordings[..32]), &recordings[..32]);
        assert_eq!(conflicts_logged(&recordings[..33]), &recordings[..32]);
        assert_eq!(conflicts_logged(&recordings[..3]), [1, 2, 3]);
        assert!(conflicts_logged(&[]).is_empty());
    }

    /// The line of missing sealed ranges counts their recordings and
    /// names the first ranges, [`MISSING_LOGGED`] at most, in the order
    /// given (karyos#1376).
    #[test]
    fn a_missing_line_counts_recordings_and_names_at_most_its_cap_of_ranges() {
        assert_eq!(MISSING_LOGGED, 8);
        assert_eq!(missing_logged(&[]), (0, String::new()));
        assert_eq!(
            missing_logged(&[(3, 0, 8192, 5)]),
            (1, "recording 3 [0, 8192) seal record 5".to_owned())
        );
        // Two ranges of recording 1, then one of each of 2 to 11.
        let mut ranges: Vec<MissingRange> = vec![(1, 0, 16, 0), (1, 32, 48, 4)];
        ranges.extend((2..=11).map(|recording| (recording, 0, 8, recording * 10)));
        let (recordings, listed) = missing_logged(&ranges);
        assert_eq!(recordings, 11);
        let named: Vec<&str> = listed.split("; ").collect();
        assert_eq!(named.len(), 8, "{listed}");
        assert_eq!(named[0], "recording 1 [0, 16) seal record 0");
        assert_eq!(named[1], "recording 1 [32, 48) seal record 4");
        assert_eq!(named[7], "recording 7 [0, 8) seal record 70");
        let (recordings, listed) = missing_logged(&ranges[..8]);
        assert_eq!((recordings, listed.split("; ").count()), (7, 8));
    }

    /// The line of recordings the start could not settle or reconcile
    /// counts the recordings and names the first entries,
    /// [`UNRECOVERED_LOGGED`] at most, with their cause words (karyos#1384,
    /// karyos#1389).
    #[test]
    fn an_unrecovered_line_counts_recordings_and_names_at_most_its_cap() {
        use karyos_archive::agent::{Unrecovered, UnrecoveredCause};
        let one =
            |recording, cause, error: &str| Unrecovered::new(recording, cause, error.to_owned());
        assert_eq!(UNRECOVERED_LOGGED, 8);
        assert_eq!(unrecovered_logged(&[]), (0, String::new()));
        assert_eq!(
            unrecovered_logged(&[one(3, UnrecoveredCause::Settle, "denied")]),
            (1, "recording 3 settle: denied".to_owned())
        );
        // Recording 1 twice, then one entry of each of 2 to 11.
        let mut all = vec![
            one(1, UnrecoveredCause::OffloadReconcile, "a"),
            one(1, UnrecoveredCause::PurgeReconcile, "b"),
        ];
        all.extend((2..=11).map(|recording| one(recording, UnrecoveredCause::Settle, "c")));
        let (recordings, listed) = unrecovered_logged(&all);
        assert_eq!(recordings, 11);
        let named: Vec<&str> = listed.split("; ").collect();
        assert_eq!(named.len(), 8, "{listed}");
        assert_eq!(named[0], "recording 1 offload reconcile: a");
        assert_eq!(named[1], "recording 1 purge reconcile: b");
        assert_eq!(named[7], "recording 7 settle: c");
    }

    /// A line of stopped sealing names each recording with its unsealed
    /// range and its reason, [`UNSEALED_LOGGED`] at most, in the order
    /// given (karyos#1380).
    #[test]
    fn a_line_of_stopped_sealing_names_at_most_its_cap_with_each_reason() {
        fn stopped(recording: u64, reason: SealingStop) -> SealingStopped {
            SealingStopped::new(recording, 4096, 8192, reason)
        }
        assert_eq!(UNSEALED_LOGGED, 8);
        assert_eq!(sealing_stops_logged(&[]), String::new());
        let loss = SealingStop::RecordedLoss {
            from: 4160,
            to: 5120,
        };
        assert_eq!(
            sealing_stops_logged(&[
                stopped(3, loss),
                stopped(5, SealingStop::Unreadable),
                stopped(6, SealingStop::ReadFailed)
            ]),
            "recording 3 [4096, 8192) unsealed: it recorded the loss of [4160, 5120); \
             recording 5 [4096, 8192) unsealed: its store could not be read; \
             recording 6 [4096, 8192) unsealed: a read of its store failed, and is tried \
             again at every seal interval"
        );
        let many: Vec<SealingStopped> = (1..=11).map(|id| stopped(id, loss)).collect();
        let listed = sealing_stops_logged(&many);
        let named: Vec<&str> = listed.split("; ").collect();
        assert_eq!(named.len(), 8, "{listed}");
        assert!(named[7].starts_with("recording 8 "), "{listed}");
    }

    /// An unreadable archive directory refuses the recording, never
    /// assumes room.
    #[test]
    fn an_unreadable_archive_directory_refuses_the_recording() {
        let base = std::env::temp_dir();
        let dir = base.join(format!("karyosd-floor-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut host = host(&dir, &base.join("karyosd-no-such-archive/x"), 0);
        let Err(HostRefusal(reason)) = host.open_recording(&start(3)) else {
            panic!("a recording opened with no readable free space");
        };
        assert!(reason.contains("unreadable"), "{reason}");
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
