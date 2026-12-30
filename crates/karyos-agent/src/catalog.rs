// SPDX-License-Identifier: Apache-2.0

//! The Archive catalog of a driver (SPEC §11; quantstratum-docs:
//! karyos/design/management-agent-gap-analysis.md, M11): the recordings
//! the agent lists over the Archive's control streams, off by default.
//!
//! - **Where.** A driver given an Archive (`--archive DIR=REQ,RESP[,STATE]`, the third the retention state stream of ADR-0101)
//!   names the two control streams its host configured
//!   (archive-control-codec.md §7a). The request stream is shared by every
//!   requester, so the host configures it concurrent; the agent takes a
//!   concurrent handle on it and subscribes the response stream.
//! - **Cost.** The agent becomes a full IPC client of that driver, beside
//!   its tool attach: one client slot, one concurrent publisher on the
//!   request stream and one subscriber on the response stream.
//! - **Off the refresh path.** A thread per such driver connects with a
//!   short bounded timeout, lists with
//!   [`karyos_archive::client::list::RecordingLister`] within a deadline,
//!   and lists again after an interval. A failure (the connection, a grant,
//!   a refusal, a listing past its deadline, the driver closing under the
//!   agent's attach) is counted in the view and retried after the
//!   interval, on a new connection unless the Archive refused. The view
//!   keeps the last complete listing.
//! - **The Archive's state (karyos#1768).** After a listing the thread asks for
//!   the retention state, if its stream is given, and for the durable positions,
//!   and publishes all of it at once as one [`crate::archive_state`].
//! - **Correlation.** The agent's correlation ids carry
//!   [`CATALOG_CLIENT_ID`] in their high 32 bits; a host's other
//!   requesters must not use it (§7a).

use std::time::Duration;

#[cfg(target_os = "linux")]
pub(crate) use watch::CatalogWatch;

/// The high 32 bits of the agent's correlation ids: "AGNT".
pub const CATALOG_CLIENT_ID: u32 = 0x4147_4E54;
/// The default wait for each message of the connection and the grants.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
/// The default bound on one listing.
pub const DEFAULT_LIST_DEADLINE: Duration = Duration::from_secs(5);
/// The default interval between listings, and before a retry.
pub const DEFAULT_LIST_EVERY: Duration = Duration::from_secs(10);

/// The Archive control streams of a driver's host (§7a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveStreams {
    /// The request stream id, configured concurrent.
    pub requests: i32,
    /// The response stream id.
    pub responses: i32,
    /// The stream the Archive answers retention state queries on
    /// (ADR-0101), when its host configures one.
    pub retention: Option<i32>,
}

impl ArchiveStreams {
    /// The streams `requests` and `responses`, with no retention state
    /// stream.
    #[must_use]
    pub fn new(requests: i32, responses: i32) -> Self {
        Self {
            requests,
            responses,
            retention: None,
        }
    }

    /// With `retention`, the retention state answer stream (ADR-0101).
    #[must_use]
    pub const fn with_retention(mut self, retention: i32) -> Self {
        self.retention = Some(retention);
        self
    }
}

/// How the agent lists one driver's catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogConfig {
    /// The control streams.
    pub streams: ArchiveStreams,
    /// The wait for each message of the connection and the grants.
    pub connect_timeout: Duration,
    /// The bound on one listing.
    pub list_deadline: Duration,
    /// The interval between listings, and before a retry.
    pub every: Duration,
    /// The high 32 bits of the correlation ids.
    pub client_id: u32,
}

impl CatalogConfig {
    /// Listing over `streams` with the default timing.
    #[must_use]
    pub fn new(streams: ArchiveStreams) -> Self {
        Self {
            streams,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            list_deadline: DEFAULT_LIST_DEADLINE,
            every: DEFAULT_LIST_EVERY,
            client_id: CATALOG_CLIENT_ID,
        }
    }

    /// With `connect_timeout` per message, `list_deadline` per listing and
    /// `every` between listings.
    #[must_use]
    pub fn with_timing(
        mut self,
        connect_timeout: Duration,
        list_deadline: Duration,
        every: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.list_deadline = list_deadline;
        self.every = every;
        self
    }
}

#[cfg(target_os = "linux")]
mod watch {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use karyos_archive::catalog::{FailKind, StopReason};
    use karyos_archive::client::connection::{ArchiveConnection, ControlStreams};
    use karyos_archive::client::connection::{Requests, Responses};
    use karyos_archive::client::list::{
        ListPoll, ListedRecording, ListerConfig, Listing, RecordingLister,
    };
    use karyos_archive::client::retention_state::{RetentionStatePoll, RetentionStateRequester};
    use karyos_archive::client::{ControlRequests, ControlResponses};
    use karyos_archive::control::{
        FREE_UNKNOWN, HoldState, MAX_LIST_COUNT, NO_EXPIRY, RecordingState, RetentionDescriptor,
    };
    use karyos_archive::durable::{DurablePoll, DurableQuery};
    use karyos_client::ipc::RemoteClient;
    use karyos_client::{Client, Context};
    use karyos_sys::host_clock::host_monotonic_ns;
    use karyos_sys::term_bytes::SharedTerms;

    use super::CatalogConfig;
    use crate::api::{Catalog, CatalogRecording, RecordingRetention, RetentionView};
    use crate::archive_state::ArchiveState;

    /// The high 16 bits of the retention state queries' client id; the
    /// low 16 are this process's, so two agents of one host do not share
    /// correlation ids on the shared response stream (Codex review of
    /// #1177).
    const RETENTION_STATE_CLIENT_BASE: u32 = 0x4b53_0000;
    /// The recordings the view keeps the retention of at most: the pages
    /// of one query, each [`MAX_LIST_COUNT`] long.
    const MAX_RETENTION_RECORDINGS: usize = 16 * 1000;
    /// What the view says of an Archive without version 2 (ADR-0101).
    pub(crate) const UNSUPPORTED: &str = "retention state unsupported by this Archive";

    /// How long the thread sleeps between polls of a listing.
    const TICK: Duration = Duration::from_millis(1);
    /// How long it sleeps between polls of the connection while it waits.
    const IDLE_TICK: Duration = Duration::from_millis(10);

    /// The high 16 bits of the durable position queries' client id, the low
    /// 16 being this process's, as the retention state's are.
    const DURABLE_CLIENT_BASE: u32 = 0x4b44_0000;
    /// The recordings asked for their durable position after one listing, at
    /// most, and the bound on asking them all (karyos#1768).
    const MAX_DURABLE_QUERIES: usize = 256;
    const DURABLE_DEADLINE: Duration = Duration::from_secs(1);

    /// What the thread last found.
    #[derive(Debug, Default)]
    struct Found {
        /// The catalog, each part of it as soon as it is read.
        catalog: Mutex<Catalog>,
        /// The Archive's state and the host time of its listing, replaced as a
        /// whole once a collection has ended (karyos#1768).
        state: Mutex<Option<(Arc<ArchiveState>, u64)>>,
    }

    /// What goes on across refreshes and sessions, so that a late answer to an
    /// expired query never matches a later one (Codex review of #1177).
    struct Requesters {
        retention: Option<RetentionStateRequester>,
        /// The sequence of the next durable position query.
        durable: u32,
    }

    /// A connection's handle, lent to a requester that owns its transports.
    struct Lent<'a, T>(&'a mut T);

    impl<T: ControlRequests> ControlRequests for Lent<'_, T> {
        fn send(&mut self, message: &[u8]) -> bool {
            self.0.send(message)
        }
    }

    impl<T: ControlResponses> ControlResponses for Lent<'_, T> {
        fn next(&mut self, out: &mut [u8]) -> Option<usize> {
            self.0.next(out)
        }
    }

    /// What the agent tells the thread.
    #[derive(Debug, Default)]
    struct Signals {
        /// Stop for good.
        stop: AtomicBool,
        /// The agent saw the driver close or become unavailable: the
        /// session ends now rather than at its deadline.
        gone: AtomicBool,
    }

    /// Why a wait ended.
    enum Wake {
        Elapsed,
        Stop,
        Gone,
    }

    /// The thread listing one driver's catalog, and what it last found.
    #[derive(Debug)]
    pub(crate) struct CatalogWatch {
        found: Arc<Found>,
        signals: Arc<Signals>,
        thread: Option<JoinHandle<()>>,
    }

    impl CatalogWatch {
        /// Starts listing the catalog of the driver in `dir`.
        pub(crate) fn start(dir: PathBuf, config: CatalogConfig) -> Self {
            let found = Arc::new(Found::default());
            let signals = Arc::new(Signals::default());
            let thread = {
                let (found, signals) = (Arc::clone(&found), Arc::clone(&signals));
                std::thread::Builder::new()
                    .name("karyos-agent-catalog".to_owned())
                    .spawn(move || run(&dir, config, &found, &signals))
            };
            let thread = match thread {
                Ok(thread) => Some(thread),
                Err(error) => {
                    // No thread: the view says so, and nothing lists.
                    fail(&found, &format!("no catalog thread: {error}"));
                    None
                }
            };
            Self {
                found,
                signals,
                thread,
            }
        }

        /// What it last found.
        pub(crate) fn view(&self) -> Catalog {
            lock(&self.found.catalog).clone()
        }

        /// The Archive's state of the last collection that ended, and the host
        /// time of its listing (karyos#1768).
        pub(crate) fn state(&self) -> Option<(Arc<ArchiveState>, u64)> {
            lock(&self.found.state).clone()
        }

        /// The agent saw the driver close or become unavailable: the
        /// session ends at once, is counted as a failure, and a new one is
        /// tried after the interval (REVIEWER-02's P3-2 on #488).
        pub(crate) fn driver_gone(&self) {
            self.signals.gone.store(true, Ordering::Release);
        }
    }

    impl Drop for CatalogWatch {
        fn drop(&mut self) {
            self.signals.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
        shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a failure. The catalog and the state stay those of the last read,
    /// and say that a later one failed.
    fn fail(found: &Found, error: &str) {
        let mut catalog = lock(&found.catalog);
        catalog.failures = catalog.failures.checked_add(1).unwrap_or(catalog.failures);
        catalog.last_error = Some(error.to_owned());
        drop(catalog);
        if let Some((state, _)) = lock(&found.state).as_mut() {
            let mut failed = ArchiveState::clone(state);
            failed.last_error = Some(error.to_owned());
            *state = Arc::new(failed.bounded());
        }
    }

    /// Publishes the state of one collection: the listing and the retention state
    /// that the catalog has now, and the positions `answered` after them. The
    /// thread that calls this is the only one that writes the catalog, so its parts
    /// are of this collection.
    fn collected(found: &Found, answered: &BTreeMap<u64, (u64, u64)>, partial: bool) {
        let catalog = lock(&found.catalog).clone();
        let state = ArchiveState::from_catalog(&catalog, answered, partial);
        if let Some((state, listed_at)) = state.zip(catalog.listed_at) {
            *lock(&found.state) = Some((Arc::new(state), listed_at));
        }
    }

    /// Keeps `listing` in the view; `false` when this agent cannot name all of it.
    fn listed(found: &Found, listing: Listing) -> bool {
        // A state or stop reason a later Archive version decodes has no
        // name in this API: the listing fails, the last catalog stays
        // (owner item 41).
        let Some(recordings) = listing.recordings.iter().map(recording).collect() else {
            fail(
                found,
                "a recording state or stop reason this agent does not know",
            );
            return false;
        };
        let mut catalog = lock(&found.catalog);
        catalog.recordings = recordings;
        catalog.left_out = listing.left_out;
        catalog.listed_at = Some(host_monotonic_ns());
        catalog.listings = catalog.listings.checked_add(1).unwrap_or(catalog.listings);
        catalog.last_error = None;
        true
    }

    /// Keeps a retention state answer, or the failure, in the view.
    fn retained(shared: &Mutex<Catalog>, read: Result<RetentionView, String>) {
        let mut catalog = lock(shared);
        match read {
            Ok(view) => catalog.retention = Some(view),
            Err(error) => {
                let mut view = catalog.retention.take().unwrap_or_default();
                view.last_error = Some(error);
                catalog.retention = Some(view);
            }
        }
    }

    /// The view of one descriptor.
    fn retention_of(descriptor: &RetentionDescriptor) -> RecordingRetention {
        let some = |value: u64| (value != 0).then_some(value);
        RecordingRetention {
            recording_id: descriptor.recording_id,
            hold: match descriptor.hold {
                HoldState::None => "none",
                HoldState::Held => "held",
                HoldState::Pending => "pending",
                _ => "unknown",
            },
            hold_since_ns: some(descriptor.hold_since_ns),
            close_time_ns: some(descriptor.close_time_ns),
            earliest_expiry_ns: (descriptor.earliest_expiry_ns != NO_EXPIRY)
                .then_some(descriptor.earliest_expiry_ns),
            policy: (descriptor.policy != 0)
                .then_some((descriptor.policy, descriptor.policy_version)),
        }
    }

    /// This process's retention state client id.
    fn retention_state_client_id() -> u32 {
        RETENTION_STATE_CLIENT_BASE | (std::process::id() & 0xFFFF)
    }

    /// Reads the Archive's retention state (ADR-0101) over the lister's
    /// own request and response handles (`requests`, `shared`), its
    /// answers on `own`, the agent's subscription to the Archive's
    /// retention state stream: `None` when that stream could not be
    /// subscribed to, as on a version 1 host, which has none. The query
    /// is sent all the same: a version 1 Archive answers it code 5
    /// ("retention state unsupported by this Archive"), a version 2 one
    /// with no such stream code 1. Pages from the first recording until a
    /// page comes back short, within `config.list_deadline` each. Read
    /// only. With the view, whether it stopped at its bound, so that it may not
    /// be of every recording.
    fn retention_state(
        client: &mut Client<RemoteClient>,
        requester: &mut RetentionStateRequester,
        transports: (&mut Requests<SharedTerms>, &mut Responses<SharedTerms>),
        own: Option<&mut Responses<SharedTerms>>,
        config: CatalogConfig,
        signals: &Signals,
    ) -> Result<(RetentionView, bool), String> {
        let (requests, shared) = transports;
        let mut own = own;
        let mut view = RetentionView::default();
        let mut from_id = 0u64;
        let page = usize::try_from(MAX_LIST_COUNT).unwrap_or(usize::MAX);
        let partial = loop {
            requester.start(from_id, MAX_LIST_COUNT);
            let start = Instant::now();
            let answered = loop {
                if signalled(signals).is_some() {
                    return Err("the driver closed".to_owned());
                }
                let _ = client.poll();
                match requester.poll(requests, shared, own.as_deref_mut()) {
                    RetentionStatePoll::Answered {
                        descriptors,
                        summary,
                    } => break (descriptors, summary),
                    RetentionStatePoll::Unsupported => return Err(UNSUPPORTED.to_owned()),
                    RetentionStatePoll::Incomplete { received, count } => {
                        return Err(format!(
                            "an incomplete answer: {received} of {count} recordings arrived"
                        ));
                    }
                    RetentionStatePoll::Refused { code, message } => {
                        return Err(format!("refused ({code:?}): {message}"));
                    }
                    RetentionStatePoll::Invalid => {
                        return Err("the query does not encode".to_owned());
                    }
                    _ => {
                        if start.elapsed() >= config.list_deadline {
                            return Err("no retention state within its deadline".to_owned());
                        }
                        std::thread::sleep(TICK);
                    }
                }
            };
            let (descriptors, summary) = answered;
            let last = descriptors.last().map(|descriptor| descriptor.recording_id);
            for descriptor in &descriptors {
                if view.recordings.len() < MAX_RETENTION_RECORDINGS {
                    view.recordings.push(retention_of(descriptor));
                }
            }
            view.min_free_bytes = summary.min_free_bytes;
            view.free_bytes = (summary.free_bytes != FREE_UNKNOWN).then_some(summary.free_bytes);
            match last.and_then(|last| last.checked_add(1)) {
                Some(next)
                    if descriptors.len() >= page
                        && view.recordings.len() < MAX_RETENTION_RECORDINGS =>
                {
                    from_id = next;
                }
                next => break next.is_some() && descriptors.len() >= page,
            }
        };
        view.read_at = Some(host_monotonic_ns());
        Ok((view, partial))
    }

    fn recording(listed: &ListedRecording) -> Option<CatalogRecording> {
        let (recording, position, stopped_ns, stop_reason, incomplete) = match listed.state {
            RecordingState::Recording {
                written,
                incomplete,
            } => (true, written, None, None, incomplete),
            RecordingState::Stopped(stop) => (
                false,
                stop.position,
                Some(stop.time_ns),
                Some(reason(stop.reason)?.to_owned()),
                stop.incomplete,
            ),
            _ => return None,
        };
        Some(CatalogRecording {
            recording_id: listed.recording_id,
            stream_id: listed.stream_id,
            session_id: listed.session_id,
            channel: listed.channel.clone(),
            start: listed.start,
            start_time_ns: listed.start_time_ns,
            recording,
            position,
            stopped_ns,
            stop_reason,
            incomplete,
        })
    }

    fn reason(reason: StopReason) -> Option<&'static str> {
        Some(match reason {
            StopReason::Normal => "normal",
            StopReason::Recovered => "recovered",
            StopReason::Empty => "empty",
            StopReason::Lapped => "lapped",
            StopReason::Stopped => "stopped",
            StopReason::Shutdown => "shutdown",
            StopReason::Failed(FailKind::Source) => "failed_source",
            StopReason::Failed(FailKind::RequiredLapped) => "failed_required_lapped",
            StopReason::Failed(FailKind::Invalid) => "failed_invalid",
            _ => return None,
        })
    }

    /// What the signals ask now, if anything.
    fn signalled(signals: &Signals) -> Option<Wake> {
        if signals.stop.load(Ordering::Acquire) {
            Some(Wake::Stop)
        } else if signals.gone.load(Ordering::Acquire) {
            Some(Wake::Gone)
        } else {
            None
        }
    }

    /// Sleeps `every`, unless signalled; polls `client` meanwhile, so its
    /// connection stays alive.
    fn wait(client: Option<&mut Client<RemoteClient>>, every: Duration, signals: &Signals) -> Wake {
        let start = Instant::now();
        let mut client = client;
        while start.elapsed() < every {
            if let Some(wake) = signalled(signals) {
                return wake;
            }
            if let Some(client) = client.as_mut() {
                let _ = client.poll();
            }
            std::thread::sleep(IDLE_TICK.min(every));
        }
        signalled(signals).unwrap_or(Wake::Elapsed)
    }

    /// Asks the Archive for the written and the durable position (schema 4,
    /// R-CORE-12) of each recording that still records in the last listing, one at
    /// a time over the lister's own handles: at most [`MAX_DURABLE_QUERIES`] of
    /// them, none after [`DURABLE_DEADLINE`]. One not answered is left out, so its
    /// durable position is shown as unknown. `None` for an Archive without schema
    /// 4, which is not asked again on this connection.
    fn durable_positions(
        client: &mut Client<RemoteClient>,
        (requests, responses): (&mut Requests<SharedTerms>, &mut Responses<SharedTerms>),
        sequence: &mut u32,
        catalog: &Mutex<Catalog>,
        signals: &Signals,
    ) -> Option<BTreeMap<u64, (u64, u64)>> {
        let recording: Vec<u64> = lock(catalog)
            .recordings
            .iter()
            .filter(|recording| recording.recording)
            .map(|recording| recording.recording_id)
            .take(MAX_DURABLE_QUERIES)
            .collect();
        let client_id = DURABLE_CLIENT_BASE | (std::process::id() & 0xFFFF);
        let mut query =
            DurableQuery::new(client_id, Lent(requests), Lent(responses)).with_sequence(*sequence);
        let mut positions = Some(BTreeMap::new());
        let start = Instant::now();
        'recordings: for id in recording {
            if start.elapsed() >= DURABLE_DEADLINE {
                break;
            }
            query.ask(id);
            loop {
                if signalled(signals).is_some() {
                    break 'recordings;
                }
                let _ = client.poll();
                match query.poll() {
                    DurablePoll::Pending => {
                        if start.elapsed() >= DURABLE_DEADLINE {
                            break 'recordings;
                        }
                        std::thread::sleep(TICK);
                    }
                    DurablePoll::Done(position) if position.recording_id == id => {
                        if let Some(positions) = &mut positions {
                            let _ = positions.insert(id, (position.written, position.durable));
                        }
                        break;
                    }
                    DurablePoll::Unsupported => {
                        positions = None;
                        break 'recordings;
                    }
                    _ => break,
                }
            }
        }
        *sequence = query.sequence();
        positions
    }

    fn run(dir: &Path, config: CatalogConfig, found: &Found, signals: &Signals) {
        let mut requesters = Requesters {
            retention: config.streams.retention.map(|stream_id| {
                RetentionStateRequester::new(retention_state_client_id(), stream_id, "karyos:ipc")
            }),
            durable: 1,
        };
        while !signals.stop.load(Ordering::Acquire) {
            if let Err(error) = session(dir, config, found, signals, &mut requesters) {
                fail(found, &error);
            }
            // Between sessions only a stop matters: the signal that ended
            // the last one is spent, and the next connection finds out
            // whether the driver is back.
            signals.gone.store(false, Ordering::Release);
            while matches!(wait(None, config.every, signals), Wake::Gone) {
                signals.gone.store(false, Ordering::Release);
            }
            if signals.stop.load(Ordering::Acquire) {
                return;
            }
        }
    }

    /// One connection: lists until a failure that needs a new one, or
    /// until asked to stop (`Ok`).
    fn session(
        dir: &Path,
        config: CatalogConfig,
        found: &Found,
        signals: &Signals,
        requesters: &mut Requesters,
    ) -> Result<(), String> {
        // A close seen before this connection is not this one's.
        signals.gone.store(false, Ordering::Release);
        let context = Context::builder()
            .dir(dir)
            .timeout(config.connect_timeout)
            .build()
            .map_err(|error| format!("context: {error}"))?;
        let mut client = Client::connect(context).map_err(|error| format!("connect: {error}"))?;
        let (requests, responses) = ArchiveConnection::open(
            &mut client,
            ControlStreams::new(config.streams.requests, config.streams.responses),
        )
        .map_err(|error| error.to_string())?
        .into_transports();
        let mut lister =
            RecordingLister::new(ListerConfig::new(config.client_id), requests, responses);
        // The retention state answer stream, subscribed to once per
        // session; a host without it (a version 1 Archive's) leaves `None`
        // and the query still asks, to tell which it is (ADR-0101).
        let mut own = match config.streams.retention {
            Some(stream_id) => Responses::open(&mut client, stream_id).ok(),
            None => None,
        };
        // Whether to ask for durable positions: until the Archive says that
        // it has no schema 4.
        let mut ask_durable = true;
        loop {
            lister.start();
            let start = Instant::now();
            loop {
                match signalled(signals) {
                    Some(Wake::Stop) => return Ok(()),
                    Some(_) => return Err("the driver closed".to_owned()),
                    None => {}
                }
                let _ = client.poll();
                match lister.poll() {
                    ListPoll::Done(listing) => {
                        let known = listed(found, listing);
                        let mut partial = false;
                        if let Some(requester) = requesters.retention.as_mut() {
                            let read = retention_state(
                                &mut client,
                                requester,
                                lister.transports_mut(),
                                own.as_mut(),
                                config,
                                signals,
                            );
                            partial = read.as_ref().is_ok_and(|(_, partial)| *partial);
                            retained(&found.catalog, read.map(|(view, _)| view));
                        }
                        // The state stays that of the last listing known whole.
                        if !known {
                            break;
                        }
                        let answered = if ask_durable {
                            durable_positions(
                                &mut client,
                                lister.transports_mut(),
                                &mut requesters.durable,
                                &found.catalog,
                                signals,
                            )
                        } else {
                            None
                        };
                        ask_durable = answered.is_some();
                        // Cut short, it is no collection that ended.
                        if signalled(signals).is_none() {
                            collected(found, &answered.unwrap_or_default(), partial);
                        }
                        break;
                    }
                    // The Archive answered: the connection stays.
                    ListPoll::Refused { code, message } => {
                        fail(found, &format!("refused ({code:?}): {message}"));
                        break;
                    }
                    ListPoll::Idle => break,
                    _ => {
                        if start.elapsed() >= config.list_deadline {
                            return Err("no listing within its deadline".to_owned());
                        }
                        std::thread::sleep(TICK);
                    }
                }
            }
            match wait(Some(&mut client), config.every, signals) {
                Wake::Elapsed => {}
                Wake::Stop => return Ok(()),
                Wake::Gone => return Err("the driver closed".to_owned()),
            }
        }
    }
}
