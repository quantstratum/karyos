// SPDX-License-Identifier: Apache-2.0

//! `karyosd`'s replica side of recording replication (quantstratum-docs:
//! karyos/adr/0102-replication-pushed-from-the-source.md decisions 3 to 6,
//! 8 and 10; design archive-replication.md §4; karyos#1113).
//!
//! Each `--replica` is one replication this Archive's operator accepts:
//! the source's address, the recording, and the stream it arrives on, a
//! bind endpoint the network subscription listens at. The replica only
//! listens; it sends nothing back but the stream's own status messages.
//!
//! - **Authorization** is the triple (source address, recording id,
//!   destination stream). Only images of the stream from the source's
//!   address are read; a message naming another recording is dropped and
//!   counted.
//! - **The newest incarnation.** Each request of the source comes on a
//!   fresh incarnation (a new session). The replica follows the newest
//!   image of its source and retires an older one when a newer binds, so
//!   nothing an older incarnation still delivers gets through.
//! - **The start comes first.** Payload of a request is ignored until its
//!   `streaming` status arrived. When that status's `source_start` lies
//!   above the end of the replica's last verified range, the missing
//!   interval is committed to the copy catalog as a gap, durably, before
//!   the first range is taken, and the copy starts again at the source's
//!   start.
//! - **Bytes and seals** go to [`Receiver`]: stored bytes are compared,
//!   never overwritten; a seal counts its range only once it verifies on
//!   the replica's own bytes, recorded with its arrival profile. Bytes
//!   past the tail are dropped and counted as gaps, mismatches counted
//!   and reported apart.
//! - **Lag** is against the last `ReplicationStatus`, and unknown before
//!   any and after 3 s without one (decision 8).
//! - **An interrupted replication** raises the alarm: a warning and a
//!   counter.
//!
//! The replica's store, journal and copy catalog are its own, in
//! `<archive>/replicas/<recording>`: the agent's files are locked by the
//! agent.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use karyos_archive::control::{ControlMessage, ResponseCode};
use karyos_archive::disk::{Disk, StdDisk};
use karyos_archive::integrity::copies::{ArrivalProfile, CopyCatalog, CopyState, Enforcement};
use karyos_archive::integrity::journal::IntegrityJournal;
use karyos_archive::integrity::replication::{Replica, ReplicationLag, Verdict};
use karyos_archive::replication::transport::{ReceiveError, Receiver};
use karyos_archive::replication::{ReplicationMessage, ReplicationStatus, State};
use karyos_archive::segment::{Geometry, SegmentError, SegmentStore, SyncPolicy};
use karyos_client::{ClientSubscription, MessageLimit};
use karyos_driver::DriverError;
use karyos_driver::embedded::{AggregateHandle, EmbeddedDriver};
use karyos_driver::net::NetworkSubscription;
use karyos_io::backend::driver::Backend;
use karyos_protocol::channel::{Destination, Security, UdpConfig};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::Role;
use karyos_sys::term_bytes::SharedTerms;

use crate::args::ReplicaOption;

/// How long without a status before the lag reads unknown: three status
/// intervals (ADR-0102 decision 8).
pub const LAG_STALE: Duration = Duration::from_secs(3);

/// How long a replica stays away to make its source ask again from its
/// start: past the default image liveness timeout (10 s), so the source's
/// publication sees the receiver gone, then back (ADR-0102 decision 7).
pub const REJOIN_PAUSE: Duration = Duration::from_secs(12);

/// Messages read per duty at most.
const MESSAGES_PER_DUTY: usize = 16;

/// How long a replica that followed an incarnation past its start waits
/// for a newer one before it leaves (karyos#1067, ADR-0102 decision 7).
///
/// A restarted replica first follows the source's old incarnation at its
/// tail. The source sees the replica back, waits
/// [`RECONNECT_SETTLE`](crate::daemon_replication::RECONNECT_SETTLE) for
/// the connection to hold, stops its request and asks again after its
/// backoff, which is
/// [`BACKOFF_FIRST`](crate::daemon_replication::BACKOFF_FIRST) after a
/// request that streamed: the new incarnation comes within their sum. The
/// grace is twice that sum, for a loaded host. Leaving at once would hide
/// the replica from the source before its connection settled, and the
/// two would never meet. A source whose backoff grew (requests that
/// failed) may take longer: the replica then leaves, comes back after
/// [`REJOIN_PAUSE`], and the source asks again once it settles; only time
/// is lost.
pub(crate) const LATE_JOIN_GRACE: Duration = crate::daemon_replication::RECONNECT_SETTLE
    .saturating_add(crate::daemon_replication::BACKOFF_FIRST)
    .saturating_mul(2);

/// The longest message a replication stream carries.
const MAX_MESSAGE: usize = karyos_archive::replication::RECORDING_BYTES.max_length as usize;

/// Why the replicas did not start.
#[derive(Debug)]
pub enum ReplicaStartError {
    /// A replica on a network nobody declared trusted (decision 10).
    Untrusted,
    /// Two replicas of one recording: they would share a directory.
    Duplicate(u64),
    /// A replica's directory, store, journal or catalog failed to open.
    Store(String),
    /// The network subscription was refused.
    Subscribe(DriverError),
}

impl std::fmt::Display for ReplicaStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Untrusted => write!(
                f,
                "replica refused: no --replication-trusted-network, and no authenticated \
                 profile is selected"
            ),
            Self::Duplicate(recording) => {
                write!(f, "recording {recording} is replicated here twice")
            }
            Self::Store(error) => write!(f, "replica store: {error}"),
            Self::Subscribe(error) => write!(f, "replica subscription refused: {error}"),
        }
    }
}

impl std::error::Error for ReplicaStartError {}

/// The replicas' counters, for the operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicaCounters {
    /// Ranges counted after their seal verified.
    pub counted: u64,
    /// Bytes or seals that differ from what the replica stores: refused,
    /// counted and reported apart from gaps.
    pub mismatches: u64,
    /// Bytes past the replica's tail, dropped (`replication_gaps`).
    pub replication_gaps: u64,
    /// Gap intervals committed to the copy catalog.
    pub gaps_recorded: u64,
    /// Messages dropped for not matching the configured triple.
    pub unauthorized: u64,
    /// Payload ignored: an older request's, or before its start marker.
    pub ignored: u64,
    /// Interrupted replications: the alarm.
    pub interrupted: u64,
    /// Incarnations followed.
    pub incarnations: u64,
    /// Rejoins: payload was lost, so the replica left for the source to
    /// ask again from its start.
    pub rejoins: u64,
    /// Seals of ranges already counted, replayed and verified again.
    pub already_counted: u64,
    /// Store, journal or catalog failures.
    pub failures: u64,
}

/// One accepted replication.
struct ReplicaListener {
    option: ReplicaOption,
    subscription: NetworkSubscription,
    /// The followed incarnation: its session, aggregate and reader.
    image: Option<(i32, AggregateHandle, ClientSubscription<SharedTerms>)>,
    /// The registration of the newest incarnation ever followed: an older
    /// one still exposed after the newest retired is never followed again.
    newest: Option<u64>,
    state: ReplicaState<StdDisk>,
    /// Away until then, to make the source ask again.
    away_until: Option<Instant>,
    buf: Vec<u8>,
}

/// What a replica holds of its recording and does with the messages of
/// the incarnation it follows, apart from the driver (and so testable on
/// any disk).
struct ReplicaState<D: Disk + Clone> {
    recording_id: u64,
    /// The current request: its correlation id, once its `streaming`
    /// status was seen and its start set up.
    started: Option<u64>,
    receiver: Receiver,
    replica: Replica,
    store: SegmentStore<D>,
    journal: IntegrityJournal<D>,
    copies: CopyCatalog<D>,
    /// The last status and when it arrived.
    status: Option<(ReplicationStatus, Instant)>,
    /// The store's directory and disk, to reopen it once it failed.
    dir: PathBuf,
    disk: D,
    /// The store failed: it refuses everything until reopened, which the
    /// next request's start does first.
    store_failed: bool,
    /// The request whose start setup failed: its payload is lost.
    failed_start: Option<u64>,
    /// Payload of the request was lost (a failed start, bytes past the
    /// tail, or an incarnation followed past its start with no newer one
    /// within [`LATE_JOIN_GRACE`]): the source must ask again from its
    /// start, which the listener makes it do by leaving for
    /// [`REJOIN_PAUSE`].
    rejoin: bool,
    /// When the incarnation followed now was followed past its start.
    late_since: Option<Instant>,
}

/// Every replica of a daemon.
pub struct Replicas {
    listeners: Vec<ReplicaListener>,
    counters: ReplicaCounters,
}

impl std::fmt::Debug for Replicas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replicas")
            .field("listeners", &self.listeners.len())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

/// Whether an image of `registration` may be followed, the newest
/// followed so far being `newest`: never one older, a superseded
/// incarnation (ADR-0102 decision 3). Registrations grow with each image
/// the driver exposes.
const fn follows(newest: Option<u64>, registration: u64) -> bool {
    match newest {
        Some(newest) => registration >= newest,
        None => true,
    }
}

/// The listening channel at `bind`: reliable unicast UDP on the trusted
/// profile, as the source's forwarding channel.
#[must_use]
pub fn listen_channel(bind: SocketAddr) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(bind),
        interface: None,
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

/// The replica directory of `recording` under `archive`.
#[must_use]
pub fn replica_dir(archive: &Path, recording: u64) -> PathBuf {
    archive.join("replicas").join(recording.to_string())
}

/// The replica store's geometry: fixed, so a restart reopens what it
/// wrote.
fn geometry() -> Result<Geometry, SegmentError> {
    Geometry::with_default_length(karyos_sys::sizing::MIN_TERM_LENGTH)
}

/// What one replica holds, opened or created in `dir`.
type Opened<D> = (SegmentStore<D>, IntegrityJournal<D>, CopyCatalog<D>);

/// The store of `recording` in `dir`, recovered.
fn recover_store<D: Disk>(
    disk: D,
    dir: &Path,
    recording: u64,
) -> Result<SegmentStore<D>, SegmentError> {
    SegmentStore::recover(disk, dir, recording, geometry()?, SyncPolicy::PerSegment)
        .map(|recovered| recovered.store)
}

fn open_replica<D: Disk + Clone>(
    disk: &D,
    dir: &Path,
    recording: u64,
) -> Result<Opened<D>, ReplicaStartError> {
    let failed = |error: String| ReplicaStartError::Store(format!("{}: {error}", dir.display()));
    std::fs::create_dir_all(dir).map_err(|error| failed(error.to_string()))?;
    let geometry = geometry().map_err(|error| failed(error.to_string()))?;
    let store = match recover_store(disk.clone(), dir, recording) {
        Ok(store) => store,
        Err(SegmentError::NotFound { .. }) => SegmentStore::create(
            disk.clone(),
            dir,
            recording,
            geometry,
            SyncPolicy::PerSegment,
            0,
        )
        .map_err(|error| failed(error.to_string()))?,
        Err(error) => return Err(failed(error.to_string())),
    };
    let mut journal = IntegrityJournal::open(disk.clone(), dir)
        .map_err(|error| failed(error.to_string()))?
        .journal;
    let copies = CopyCatalog::open(disk.clone(), dir, &mut journal)
        .map_err(|error| failed(error.to_string()))?;
    Ok((store, journal, copies))
}

/// The replicas' stores, opened ([`Replicas::open`]) and not yet
/// subscribed ([`Replicas::subscribe`]).
pub struct OpenedReplicas(Vec<(ReplicaOption, PathBuf, Opened<StdDisk>)>);

impl std::fmt::Debug for OpenedReplicas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OpenedReplicas")
            .field(&self.0.len())
            .finish()
    }
}

impl Replicas {
    /// Opens each replica's store and subscribes its stream at its bind
    /// endpoint: [`Replicas::open`], then [`Replicas::subscribe`]. `B`, the
    /// backend of the driver's network, is unstable until R-CORE-26.
    ///
    /// # Errors
    ///
    /// [`ReplicaStartError`].
    pub fn start<B: Backend>(
        driver: &mut EmbeddedDriver<SharedTerms, B>,
        archive: &Path,
        location: [u8; 32],
        options: &[ReplicaOption],
        trusted_network: bool,
    ) -> Result<Self, ReplicaStartError> {
        let opened = Self::open(archive, options, trusted_network)?;
        Self::subscribe(driver, location, opened)
    }

    /// Opens each replica's store under `archive`, in the order of
    /// `options`: the part of a start that waits for the disk. It needs no
    /// driver, so the daemon runs it apart from the thread that serves its
    /// driver (karyos#1356).
    ///
    /// # Errors
    ///
    /// [`ReplicaStartError::Untrusted`], [`ReplicaStartError::Duplicate`]
    /// and [`ReplicaStartError::Store`].
    pub fn open(
        archive: &Path,
        options: &[ReplicaOption],
        trusted_network: bool,
    ) -> Result<OpenedReplicas, ReplicaStartError> {
        if !options.is_empty() && !trusted_network {
            return Err(ReplicaStartError::Untrusted);
        }
        // One replica per recording: two would open one directory twice.
        for (index, option) in options.iter().enumerate() {
            if options
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.recording_id == option.recording_id)
            {
                return Err(ReplicaStartError::Duplicate(option.recording_id));
            }
        }
        let mut opened = Vec::with_capacity(options.len());
        for option in options {
            let dir = replica_dir(archive, option.recording_id);
            let stores = open_replica(&StdDisk, &dir, option.recording_id)?;
            opened.push((*option, dir, stores));
        }
        Ok(OpenedReplicas(opened))
    }

    /// Subscribes the stream of each opened replica at its bind endpoint, in
    /// their order; `location` is this copy's. `B`, the backend of the driver's
    /// network, is unstable until R-CORE-26.
    ///
    /// # Errors
    ///
    /// [`ReplicaStartError::Subscribe`].
    pub fn subscribe<B: Backend>(
        driver: &mut EmbeddedDriver<SharedTerms, B>,
        location: [u8; 32],
        opened: OpenedReplicas,
    ) -> Result<Self, ReplicaStartError> {
        let mut listeners = Vec::with_capacity(opened.0.len());
        for (option, dir, (store, journal, copies)) in opened.0 {
            let subscription = driver
                .add_network_subscription(option.stream_id, &listen_channel(option.bind))
                .map_err(ReplicaStartError::Subscribe)?;
            // Each image of it is read from its join (ADR-0100), so a
            // request's first messages are never missed (karyos#1067).
            driver
                .await_network_images(subscription, Role::Required)
                .map_err(ReplicaStartError::Subscribe)?;
            // Every copy here arrived over a trusted network: no
            // authenticated profile is selected yet (decision 10).
            let replica = Replica::new(location, 0, Enforcement::Unsupported)
                .with_profile(ArrivalProfile::Trusted);
            listeners.push(ReplicaListener {
                option,
                subscription,
                image: None,
                newest: None,
                away_until: None,
                state: ReplicaState {
                    recording_id: option.recording_id,
                    started: None,
                    receiver: Receiver::new(option.recording_id, replica),
                    replica,
                    store,
                    journal,
                    copies,
                    status: None,
                    dir,
                    disk: StdDisk,
                    store_failed: false,
                    failed_start: None,
                    rejoin: false,
                    late_since: None,
                },
                buf: vec![0; MAX_MESSAGE],
            });
        }
        Ok(Self {
            listeners,
            counters: ReplicaCounters::default(),
        })
    }

    /// The counters.
    #[must_use]
    pub const fn counters(&self) -> ReplicaCounters {
        self.counters
    }

    /// The lag of replica `index` now: `None`, unknown, before any status
    /// and while none arrived within [`LAG_STALE`].
    #[must_use]
    pub fn lag(&self, index: usize, now: Instant) -> Option<ReplicationLag> {
        self.listeners.get(index)?.lag(now)
    }

    /// One duty of every replica; returns whether anything moved. `B`, the
    /// backend of the driver's network, is unstable until R-CORE-26.
    pub fn duty<B: Backend>(&mut self, driver: &mut EmbeddedDriver<SharedTerms, B>) -> bool {
        let now = Instant::now();
        let mut worked = false;
        for listener in &mut self.listeners {
            worked |= listener.duty(driver, now, &mut self.counters);
        }
        worked
    }

    /// Drops every reader and subscription, and syncs every store. `B`, the
    /// backend of the driver's network, is unstable until R-CORE-26.
    pub fn shutdown<B: Backend>(self, driver: &mut EmbeddedDriver<SharedTerms, B>) {
        if !self.listeners.is_empty() {
            tracing::info!(counters = ?self.counters, "replicas stopped");
        }
        for mut listener in self.listeners {
            if let Some((status, _)) = listener.state.status {
                tracing::info!(
                    recording_id = listener.option.recording_id,
                    ?status,
                    "replica's last status"
                );
            }
            listener.image = None;
            if let Err(error) = listener.state.store.sync() {
                tracing::warn!(%error, "replica store not synced at shutdown");
            }
            let _ = driver.remove_network_subscription(listener.subscription);
        }
    }
}

impl ReplicaListener {
    fn lag(&self, now: Instant) -> Option<ReplicationLag> {
        let (status, at) = self.state.status?;
        if now.saturating_duration_since(at) > LAG_STALE {
            return None;
        }
        self.state
            .replica
            .lag(
                &self.state.copies,
                self.option.recording_id,
                status.source_start,
                status.sealed_end,
            )
            .ok()
    }

    fn duty<B: Backend>(
        &mut self,
        driver: &mut EmbeddedDriver<SharedTerms, B>,
        now: Instant,
        counters: &mut ReplicaCounters,
    ) -> bool {
        if let Some(until) = self.away_until {
            if now < until {
                return false;
            }
            match driver
                .add_network_subscription(self.option.stream_id, &listen_channel(self.option.bind))
            {
                Ok(subscription) => {
                    // Read from each image's join again (ADR-0100); failing
                    // that, the late-join leave is the fallback.
                    let _ = driver.await_network_images(subscription, Role::Required);
                    self.subscription = subscription;
                    self.away_until = None;
                    tracing::info!(
                        recording_id = self.option.recording_id,
                        "replica back: the source asks again from its start"
                    );
                }
                Err(error) => {
                    tracing::warn!(%error, "replica subscription not added again");
                    self.away_until = now.checked_add(Duration::from_secs(1));
                    return false;
                }
            }
        }
        let mut worked = self.follow(driver, now, counters);
        if self.state.late_join_due(now) {
            self.state.rejoin = true;
        }
        if self.state.rejoin {
            self.leave(driver, now, counters);
            return true;
        }
        for _ in 0..MESSAGES_PER_DUTY {
            let Some((_, _, reader)) = self.image.as_mut() else {
                break;
            };
            let mut length = None;
            let buf = &mut self.buf;
            let _ = reader.poll(
                |bytes, _| {
                    if let Some(into) = buf.get_mut(..bytes.len()) {
                        into.copy_from_slice(bytes);
                        length = Some(bytes.len());
                    }
                },
                MessageLimit::new(1),
            );
            let Some(length) = length else {
                break;
            };
            worked = true;
            let buf = std::mem::take(&mut self.buf);
            self.state
                .take(buf.get(..length).unwrap_or_default(), now, counters);
            self.buf = buf;
            if self.state.rejoin {
                self.leave(driver, now, counters);
                return true;
            }
        }
        worked
    }

    /// Leaves the stream for [`REJOIN_PAUSE`]: the source sees its
    /// receiver gone, then back, and asks again from its start, so payload
    /// this replica lost is sent again (ADR-0102 decision 7).
    fn leave<B: Backend>(
        &mut self,
        driver: &mut EmbeddedDriver<SharedTerms, B>,
        now: Instant,
        counters: &mut ReplicaCounters,
    ) {
        self.state.rejoin = false;
        self.state.started = None;
        self.state.failed_start = None;
        self.state.late_since = None;
        self.image = None;
        let _ = driver.remove_network_subscription(self.subscription);
        self.away_until = now.checked_add(REJOIN_PAUSE);
        counters.rejoins = counters.rejoins.saturating_add(1);
        tracing::warn!(
            recording_id = self.option.recording_id,
            "replica lost payload: it leaves so the source asks again from its start"
        );
    }

    /// Follows the newest image of the stream from the source's address:
    /// a newer incarnation retires the one followed, and its request
    /// starts again at its start marker.
    fn follow<B: Backend>(
        &mut self,
        driver: &mut EmbeddedDriver<SharedTerms, B>,
        now: Instant,
        counters: &mut ReplicaCounters,
    ) -> bool {
        // An image older than the newest followed is a superseded
        // incarnation: never followed again.
        let newest = driver
            .network_image_from(self.subscription, self.option.source)
            .filter(|(_, handle)| follows(self.newest, handle.registration()));
        let current = self
            .image
            .as_ref()
            .map(|(session, handle, _)| (*session, *handle));
        if newest == current {
            return false;
        }
        // The older image is retired: nothing it still delivers is read,
        // and its late join, if any, no longer counts (#1257 review): the
        // next image followed decides afresh.
        self.image = None;
        self.state.started = None;
        self.state.late_since = None;
        let Some((session, handle)) = newest else {
            return true;
        };
        let Some(lane) = handle.lane(Lane::ZERO) else {
            return true;
        };
        // From the image's join (ADR-0100): every message the image got,
        // so the request's start is never missed. Without an awaiting cell
        // (taken, or a required one past its deadline), at the head: the
        // late-join leave then recovers a missed start (ADR-0102 decision
        // 7).
        let (subscribed, from_join) = match driver.subscribe_image_of(self.subscription, lane) {
            Ok(reader) => (Ok(reader), true),
            Err(_) => (driver.subscribe(lane, Role::Required), false),
        };
        match subscribed {
            Ok(reader) => {
                counters.incarnations = counters.incarnations.saturating_add(1);
                tracing::info!(
                    recording_id = self.option.recording_id,
                    session,
                    source = %self.option.source,
                    "replica follows the source's newest incarnation"
                );
                self.newest = Some(handle.registration());
                let join = if from_join { 0 } else { reader.position() };
                self.state.followed(join, now);
                self.image = Some((session, handle, reader));
            }
            Err(error) => {
                tracing::warn!(%error, "replica image not subscribed");
            }
        }
        true
    }
}

impl<D: Disk + Clone> ReplicaState<D> {
    /// Reopens a store that failed, recovered to what it made durable;
    /// returns whether the store is usable.
    fn heal(&mut self, counters: &mut ReplicaCounters) -> bool {
        if !self.store_failed {
            return true;
        }
        match recover_store(self.disk.clone(), &self.dir, self.recording_id) {
            Ok(store) => {
                self.store = store;
                self.store_failed = false;
                tracing::info!(
                    recording_id = self.recording_id,
                    "replica store reopened after a failure"
                );
                true
            }
            Err(error) => {
                counters.failures = counters.failures.saturating_add(1);
                tracing::warn!(
                    recording_id = self.recording_id,
                    %error,
                    "replica store not reopened"
                );
                false
            }
        }
    }

    /// The replica followed an incarnation at stream position `join`, at
    /// `now`. The source's request on an incarnation starts at its position
    /// 0 and is sent once, so a reader that joined past it missed the
    /// request's first messages, its `streaming` status and maybe all its
    /// payload (karyos#1067: a loaded replica joined at 20096 and then
    /// waited for payload that had gone by). Unless a newer incarnation
    /// comes within [`LATE_JOIN_GRACE`], the replica leaves and the source
    /// asks again from its start (ADR-0102 decision 7). A replica that
    /// follows in time joins at 0.
    fn followed(&mut self, join: u64, now: Instant) {
        self.late_since = (join > 0).then_some(now);
        if join > 0 {
            tracing::info!(
                recording_id = self.recording_id,
                join,
                "replica followed an incarnation past its start: it waits for a newer one, then leaves"
            );
        }
    }

    /// Whether the incarnation followed past its start had no newer one
    /// for [`LATE_JOIN_GRACE`]: then its lost start makes the replica
    /// rejoin.
    fn late_join_due(&self, now: Instant) -> bool {
        self.late_since
            .is_some_and(|since| now.saturating_duration_since(since) >= LATE_JOIN_GRACE)
    }

    /// Acts on one message of the followed incarnation.
    fn take(&mut self, message: &[u8], now: Instant, counters: &mut ReplicaCounters) {
        let recording_id = self.recording_id;
        if let Ok(ControlMessage::ControlResponse(response)) = ControlMessage::decode(message) {
            if response.code != ResponseCode::Ok {
                tracing::warn!(
                    recording_id,
                    code = ?response.code,
                    message = response.message,
                    "the source refused its replication request"
                );
            }
            return;
        }
        let Ok(decoded) = ReplicationMessage::decode(message) else {
            counters.unauthorized = counters.unauthorized.saturating_add(1);
            return;
        };
        match decoded {
            ReplicationMessage::ReplicationStatus(status) => {
                if status.recording_id != recording_id {
                    counters.unauthorized = counters.unauthorized.saturating_add(1);
                    return;
                }
                self.status(&status, now, counters);
            }
            ReplicationMessage::RecordingBytes(bytes) => {
                if bytes.recording_id != recording_id {
                    counters.unauthorized = counters.unauthorized.saturating_add(1);
                    return;
                }
                if self.started != Some(bytes.correlation_id) {
                    counters.ignored = counters.ignored.saturating_add(1);
                    self.rejoin |= self.failed_start == Some(bytes.correlation_id);
                    return;
                }
                match self
                    .receiver
                    .bytes(recording_id, bytes.start, bytes.bytes, &mut self.store)
                {
                    Ok(_) => {}
                    Err(ReceiveError::PastTail { tail, start }) => {
                        counters.replication_gaps = counters.replication_gaps.saturating_add(1);
                        self.rejoin = true;
                        tracing::warn!(
                            recording_id,
                            tail,
                            start,
                            "replica bytes past its tail dropped"
                        );
                    }
                    Err(ReceiveError::Mismatch { start }) => {
                        counters.mismatches = counters.mismatches.saturating_add(1);
                        tracing::warn!(
                            recording_id,
                            start,
                            "replica bytes differ from the stored bytes: refused"
                        );
                    }
                    Err(error) => {
                        counters.failures = counters.failures.saturating_add(1);
                        self.store_failed |= matches!(error, ReceiveError::Store(_));
                        tracing::warn!(recording_id, %error, "replica bytes not stored");
                    }
                }
            }
            ReplicationMessage::SourceSeal(seal) => {
                if self.started != Some(seal.correlation_id) {
                    counters.ignored = counters.ignored.saturating_add(1);
                    self.rejoin |= self.failed_start == Some(seal.correlation_id);
                    return;
                }
                // The bytes are durable before the range they hold counts.
                if let Err(error) = self.store.sync() {
                    counters.failures = counters.failures.saturating_add(1);
                    self.store_failed = true;
                    tracing::warn!(recording_id, %error, "replica store not synced");
                    return;
                }
                match self.receiver.seal(
                    &seal.seal,
                    &mut self.store,
                    &mut self.copies,
                    &mut self.journal,
                ) {
                    Ok(Verdict::Counted(_)) => {
                        counters.counted = counters.counted.saturating_add(1);
                        tracing::info!(
                            recording_id,
                            start = seal.seal.start,
                            end = seal.seal.end,
                            "replica range counted"
                        );
                    }
                    Ok(Verdict::Corrupt(_)) => {
                        counters.mismatches = counters.mismatches.saturating_add(1);
                        tracing::warn!(
                            recording_id,
                            start = seal.seal.start,
                            end = seal.seal.end,
                            "replica seal does not verify on its bytes: nothing counted"
                        );
                    }
                    Ok(Verdict::AlreadyCounted) => {
                        counters.already_counted = counters.already_counted.saturating_add(1);
                        tracing::info!(
                            recording_id,
                            start = seal.seal.start,
                            end = seal.seal.end,
                            "replica range already counted"
                        );
                    }
                    Err(ReceiveError::SealOutOfRange { start, end, .. }) => {
                        counters.mismatches = counters.mismatches.saturating_add(1);
                        tracing::warn!(
                            recording_id,
                            start,
                            end,
                            "replica seal outside its stored bytes: refused"
                        );
                    }
                    Err(error) => {
                        counters.failures = counters.failures.saturating_add(1);
                        tracing::warn!(recording_id, %error, "replica seal not checked");
                    }
                }
            }
            _ => counters.unauthorized = counters.unauthorized.saturating_add(1),
        }
    }

    fn status(&mut self, status: &ReplicationStatus, now: Instant, counters: &mut ReplicaCounters) {
        let recording_id = self.recording_id;
        self.status = Some((*status, now));
        match status.state {
            State::Streaming => {
                // A failed store is reopened first, whatever the request.
                if !self.heal(counters) {
                    return;
                }
                // Started only once its start is set up; a failure is
                // tried again on the next status, at least once a second.
                let correlation_id = status.correlation_id;
                if self.started != Some(correlation_id) {
                    if !self.start_at(status.source_start, counters) {
                        self.failed_start = Some(correlation_id);
                    } else if !(self.rejoin && self.failed_start == Some(correlation_id)) {
                        // Unless payload after a failed start was lost:
                        // the listener then leaves, and the next request
                        // starts over.
                        self.failed_start = None;
                        self.started = Some(correlation_id);
                        tracing::info!(
                            recording_id,
                            correlation_id,
                            source_start = status.source_start,
                            "replica request started"
                        );
                    }
                }
            }
            State::Interrupted => {
                counters.interrupted = counters.interrupted.saturating_add(1);
                tracing::warn!(
                    recording_id,
                    source_start = status.source_start,
                    sealed_end = status.sealed_end,
                    "replication interrupted"
                );
            }
            state => tracing::info!(recording_id, ?state, "replication status"),
        }
    }

    /// A request starts at the source's `start`: above the replica's last
    /// verified end, the interval between is a gap of the copy, recorded
    /// before the first range, and the copy starts again at `start`.
    /// Returns whether the copy is ready for the request's first range.
    fn start_at(&mut self, start: u64, counters: &mut ReplicaCounters) -> bool {
        let recording_id = self.recording_id;
        let verified_end = match self.copies.current() {
            Ok(copies) => copies
                .into_iter()
                .filter(|copy| {
                    copy.location == self.replica.location()
                        && copy.recording == recording_id
                        && copy.state == CopyState::Verified
                })
                .map(|copy| copy.end)
                .max()
                .unwrap_or_else(|| self.store.start()),
            Err(error) => {
                counters.failures = counters.failures.saturating_add(1);
                tracing::warn!(recording_id, %error, "replica copy catalog unreadable");
                return false;
            }
        };
        if start <= verified_end {
            return true;
        }
        // Unverified bytes past the verified end are not part of the
        // boundary: they go, and the store resumes at the source's start.
        if self.store.written() > verified_end
            && let Err(error) = self.store.truncate(verified_end)
        {
            counters.failures = counters.failures.saturating_add(1);
            self.store_failed = true;
            tracing::warn!(recording_id, %error, "replica unverified tail not cut");
            return false;
        }
        let tail = self.store.written();
        if tail < start
            && let Err(error) = self.store.append_gap(tail, start)
        {
            counters.failures = counters.failures.saturating_add(1);
            self.store_failed = true;
            tracing::warn!(recording_id, %error, "replica gap not stored");
            return false;
        }
        // The store's gap is durable before the catalog commits it: a
        // crash never leaves a committed gap past the store's tail.
        if let Err(error) = self.store.sync() {
            counters.failures = counters.failures.saturating_add(1);
            self.store_failed = true;
            tracing::warn!(recording_id, %error, "replica gap not synced");
            return false;
        }
        match self.replica.gap(
            &mut self.copies,
            &mut self.journal,
            recording_id,
            verified_end,
            start,
        ) {
            Ok(recorded) => {
                if recorded {
                    counters.gaps_recorded = counters.gaps_recorded.saturating_add(1);
                }
                tracing::warn!(
                    recording_id,
                    from = verified_end,
                    to = start,
                    "replica records a gap: the source no longer holds it"
                );
                true
            }
            Err(error) => {
                counters.failures = counters.failures.saturating_add(1);
                tracing::warn!(recording_id, %error, "replica gap not recorded");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    /// The operating system's files, whose next `armed` syncs fail.
    #[derive(Debug, Clone, Default)]
    struct FlakyDisk {
        armed: std::rc::Rc<std::cell::Cell<u32>>,
    }

    impl Disk for FlakyDisk {
        type File = <StdDisk as Disk>::File;

        fn create(&mut self, path: &Path) -> std::io::Result<Self::File> {
            StdDisk.create(path)
        }
        fn create_new(&mut self, path: &Path) -> std::io::Result<Self::File> {
            StdDisk.create_new(path)
        }
        fn open(&mut self, path: &Path) -> std::io::Result<Self::File> {
            StdDisk.open(path)
        }
        fn open_read(&mut self, path: &Path) -> std::io::Result<Self::File> {
            StdDisk.open_read(path)
        }
        fn write_at(
            &mut self,
            file: &Self::File,
            offset: u64,
            bytes: &[u8],
        ) -> std::io::Result<()> {
            StdDisk.write_at(file, offset, bytes)
        }
        fn read_at(
            &mut self,
            file: &Self::File,
            offset: u64,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            StdDisk.read_at(file, offset, buf)
        }
        fn len(&mut self, file: &Self::File) -> std::io::Result<u64> {
            StdDisk.len(file)
        }
        fn set_len(&mut self, file: &Self::File, len: u64) -> std::io::Result<()> {
            StdDisk.set_len(file, len)
        }
        fn sync(&mut self, file: &Self::File) -> std::io::Result<()> {
            let armed = self.armed.get();
            if armed > 0 {
                self.armed.set(armed - 1);
                return Err(std::io::Error::other("injected sync failure"));
            }
            StdDisk.sync(file)
        }
        fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
            StdDisk.sync_dir(dir)
        }
        fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
            StdDisk.list(dir)
        }
        fn remove(&mut self, path: &Path) -> std::io::Result<()> {
            StdDisk.remove(path)
        }
        fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
            StdDisk.modified(path)
        }
        fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
            StdDisk.rename(from, to)
        }
        fn lock(&mut self, file: &Self::File) -> std::io::Result<()> {
            StdDisk.lock(file)
        }
    }

    const RECORDING: u64 = 7;

    fn state(name: &str) -> (ReplicaState<FlakyDisk>, FlakyDisk, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("karyosd-replica-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let disk = FlakyDisk::default();
        let (store, journal, copies) = open_replica(&disk, &dir, RECORDING).unwrap();
        let replica = Replica::new([3; 32], 0, Enforcement::Unsupported)
            .with_profile(ArrivalProfile::Trusted);
        let state = ReplicaState {
            recording_id: RECORDING,
            started: None,
            receiver: Receiver::new(RECORDING, replica),
            replica,
            store,
            journal,
            copies,
            status: None,
            dir: dir.clone(),
            disk: disk.clone(),
            store_failed: false,
            failed_start: None,
            rejoin: false,
            late_since: None,
        };
        (state, disk, dir)
    }

    /// A `streaming` status of request `correlation_id` from `source_start`.
    fn streaming(correlation_id: u64, source_start: u64) -> Vec<u8> {
        let mut out = vec![0u8; MAX_MESSAGE];
        let length = ReplicationMessage::ReplicationStatus(ReplicationStatus {
            correlation_id,
            recording_id: RECORDING,
            source_start,
            sealed_end: source_start,
            written: source_start,
            state: State::Streaming,
        })
        .encode(&mut out)
        .unwrap();
        out.truncate(length);
        out
    }

    /// Codex P2 4 (#1202): a request whose start setup fails once is not
    /// started, so its payload is not taken; the next status reopens the
    /// store and starts it.
    #[test]
    fn a_start_that_fails_once_is_retried_on_the_next_status() {
        let (mut state, disk, dir) = state("retry");
        let mut counters = ReplicaCounters::default();
        disk.armed.set(1);
        state.take(&streaming(9, 100), Instant::now(), &mut counters);
        assert_eq!(state.started, None, "a failed start is not started");
        assert!(state.store_failed);
        assert_eq!(counters.failures, 1);
        state.take(&streaming(9, 100), Instant::now(), &mut counters);
        assert_eq!(state.started, Some(9));
        assert!(!state.store_failed);
        assert_eq!(
            state.replica.gaps(&state.copies, RECORDING).unwrap(),
            vec![(0, 100)]
        );
        assert_eq!(state.store.written(), 100);
        assert_eq!(counters.gaps_recorded, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `RecordingBytes` of request `correlation_id` at `start`.
    fn bytes(correlation_id: u64, start: u64) -> Vec<u8> {
        let mut out = vec![0u8; MAX_MESSAGE];
        let length =
            ReplicationMessage::RecordingBytes(karyos_archive::replication::RecordingBytes {
                correlation_id,
                recording_id: RECORDING,
                start,
                bytes: &[1; 32],
            })
            .encode(&mut out)
            .unwrap();
        out.truncate(length);
        out
    }

    /// Codex P2 2 (#1219): payload after a failed start is lost, and the
    /// source has moved on: the replica does not start that request late,
    /// but asks to leave, so the source asks again from its start. A start
    /// that fails with nothing lost is simply retried (above).
    #[test]
    fn payload_lost_after_a_failed_start_makes_the_replica_rejoin() {
        let (mut state, disk, dir) = state("rejoin");
        let mut counters = ReplicaCounters::default();
        disk.armed.set(1);
        state.take(&streaming(5, 100), Instant::now(), &mut counters);
        assert_eq!(state.failed_start, Some(5));
        assert!(!state.rejoin);
        // The request's payload arrives while it is not started: lost.
        state.take(&bytes(5, 100), Instant::now(), &mut counters);
        assert!(state.rejoin, "lost payload asks for a rejoin");
        assert_eq!(counters.ignored, 1);
        // The next status reopens the store but does not start the request.
        state.take(&streaming(5, 100), Instant::now(), &mut counters);
        assert_eq!(state.started, None);
        assert!(state.rejoin);
        // Bytes past the tail of a started request ask for a rejoin too.
        state.rejoin = false;
        state.failed_start = None;
        state.take(&streaming(6, 100), Instant::now(), &mut counters);
        assert_eq!(state.started, Some(6));
        state.take(&bytes(6, 500), Instant::now(), &mut counters);
        assert!(state.rejoin);
        assert_eq!(counters.replication_gaps, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// karyos#1067: an incarnation followed at its start is read from its
    /// first message. One followed past it asks for a rejoin only once
    /// [`LATE_JOIN_GRACE`] passed without a newer incarnation, which a
    /// restarted replica gets from the source's new request; a newer one
    /// followed at its start clears it.
    #[test]
    fn an_incarnation_followed_past_its_start_makes_the_replica_rejoin_after_its_grace() {
        let (mut state, _disk, dir) = state("late-join");
        let start = Instant::now();
        state.followed(0, start);
        assert!(
            !state.late_join_due(start + LATE_JOIN_GRACE * 2),
            "followed in time"
        );
        state.followed(20_096, start);
        assert!(!state.late_join_due(start), "within its grace");
        assert!(
            !state.late_join_due(start + LATE_JOIN_GRACE / 2),
            "within its grace"
        );
        assert!(
            state.late_join_due(start + LATE_JOIN_GRACE),
            "no newer incarnation came"
        );
        // The source's new request: a newer incarnation, followed at 0.
        state.followed(0, start + LATE_JOIN_GRACE / 2);
        assert!(
            !state.late_join_due(start + LATE_JOIN_GRACE * 2),
            "a newer one came"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1257 review: the listener's own duty, not only the state's
    /// decision. A replica that followed an incarnation past its start, with
    /// no newer one, stays within the grace, then leaves at it (its network
    /// subscription removed, a rejoin counted) and subscribes again once
    /// [`REJOIN_PAUSE`] has passed, with the late join forgotten.
    #[test]
    fn a_late_join_without_a_newer_incarnation_leaves_at_the_grace_and_comes_back() {
        use karyos_driver::embedded::DriverConfig;
        use karyos_driver::net::NetworkConfig;
        let root =
            std::env::temp_dir().join(format!("karyosd-replica-duty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let options = crate::args::Options::new(root.join("driver"));
        let mut driver = EmbeddedDriver::<SharedTerms>::with_ipc(
            DriverConfig {
                network: Some(NetworkConfig::default()),
                ..DriverConfig::default()
            },
            crate::daemon::ipc_config(&options.admission),
            Box::new(karyos_driver::SystemClock::new()),
        )
        .unwrap();
        let option = ReplicaOption {
            recording_id: RECORDING,
            source: std::net::Ipv4Addr::LOCALHOST.into(),
            bind: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
            stream_id: 40,
        };
        let mut replicas =
            Replicas::start(&mut driver, &root.join("archive"), [3; 32], &[option], true).unwrap();
        let listener = &mut replicas.listeners[0];
        let mut counters = ReplicaCounters::default();
        let start = Instant::now();
        listener.state.followed(20_096, start);
        let _ = listener.duty(&mut driver, start + LATE_JOIN_GRACE / 2, &mut counters);
        assert_eq!(listener.away_until, None, "left within the grace");
        assert_eq!(counters.rejoins, 0);
        let _ = listener.duty(&mut driver, start + LATE_JOIN_GRACE, &mut counters);
        let until = listener.away_until.expect("did not leave at the grace");
        assert_eq!(until, start + LATE_JOIN_GRACE + REJOIN_PAUSE);
        assert_eq!(counters.rejoins, 1);
        assert_eq!(listener.state.late_since, None);
        // Still away until the pause ends, then back.
        let _ = listener.duty(&mut driver, until - Duration::from_millis(1), &mut counters);
        assert_eq!(listener.away_until, Some(until));
        let _ = listener.duty(&mut driver, until, &mut counters);
        assert_eq!(listener.away_until, None, "never subscribed again");
        assert_eq!(counters.rejoins, 1);
        drop(replicas);
        drop(driver);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// karyos#1067: the restart case, deterministically. A restarted
    /// replica follows the source's old incarnation at its tail (past its
    /// start), then, within the grace, the new incarnation of the source's
    /// new request at its start: it never asks to leave, at any time after.
    /// The grace is the source's settle and first backoff, twice.
    #[test]
    fn a_restarted_replica_waits_for_the_new_incarnation_and_does_not_leave() {
        use crate::daemon_replication::{BACKOFF_FIRST, RECONNECT_SETTLE};
        assert_eq!(LATE_JOIN_GRACE, (RECONNECT_SETTLE + BACKOFF_FIRST) * 2);
        let (mut state, _disk, dir) = state("restart");
        let start = Instant::now();
        // The old incarnation, at its tail.
        state.followed(21_056, start);
        // The source's new request, after its settle and first backoff.
        let new = start + RECONNECT_SETTLE + BACKOFF_FIRST;
        assert!(!state.late_join_due(new), "still within the grace");
        state.followed(0, new);
        for later in [new, start + LATE_JOIN_GRACE, start + LATE_JOIN_GRACE * 10] {
            assert!(!state.late_join_due(later), "left a followed incarnation");
        }
        assert!(!state.rejoin);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Codex P2 5 (#1202): the store's gap is synced before the copy
    /// catalog commits it. With the store's sync failing, the catalog
    /// holds no gap: a crash there never leaves a committed gap past the
    /// store's durable tail.
    #[test]
    fn a_gap_reaches_the_catalog_only_after_the_store_synced_it() {
        let (mut state, disk, dir) = state("crash-order");
        let mut counters = ReplicaCounters::default();
        disk.armed.set(1);
        state.take(&streaming(4, 64), Instant::now(), &mut counters);
        assert!(state.copies.records().is_empty(), "no gap committed");
        drop(state);
        // As after a crash: everything reopened from the files.
        let (store, mut journal, copies) = open_replica(&StdDisk, &dir, RECORDING).unwrap();
        let replica = Replica::new([3; 32], 0, Enforcement::Unsupported);
        assert!(replica.gaps(&copies, RECORDING).unwrap().is_empty());
        assert!(store.written() <= 64);
        assert!(copies.check(&mut journal).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_listening_channel_is_reliable_and_trusted() {
        let channel = listen_channel("0.0.0.0:4000".parse().unwrap());
        assert!(channel.reliable);
        assert_eq!(channel.security, Security::Trusted);
    }

    /// Codex P2 6: after the newest incarnation retires, an older image
    /// still exposed is not followed again.
    #[test]
    fn a_superseded_incarnation_is_never_followed_again() {
        assert!(follows(None, 3));
        assert!(follows(Some(5), 5));
        assert!(follows(Some(5), 9));
        assert!(!follows(Some(5), 4));
    }

    #[test]
    fn a_replica_lives_in_its_own_directory() {
        assert_eq!(
            replica_dir(Path::new("/var/archive"), 5),
            PathBuf::from("/var/archive/replicas/5")
        );
    }

    /// A replica reopens what it stored: its store, journal and catalog
    /// survive a restart.
    #[test]
    fn a_replica_reopens_its_store() {
        let dir = std::env::temp_dir().join(format!("karyosd-replica-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut store, _, _) = open_replica(&StdDisk, &dir, 7).unwrap();
        store.append(0, &[1; 64]).unwrap();
        store.sync().unwrap();
        drop(store);
        let (store, _, copies) = open_replica(&StdDisk, &dir, 7).unwrap();
        assert_eq!(store.written(), 64);
        assert!(copies.records().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
