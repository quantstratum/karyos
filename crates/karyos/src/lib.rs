// SPDX-License-Identifier: Apache-2.0

//! Public facade: the SPEC §10 client API and `karyos::Error`, and,
//! behind two features that are off by default, the Archive's client
//! (`karyos::archive`, feature `archive`) and the Cluster's client
//! (`karyos::cluster`, feature `cluster`; alpha, with no compatibility
//! promise yet). See [The Archive and the Cluster](#the-archive-and-the-cluster).
//!
//! Start at [`Client`]: a [`Context`] names the driver, and the client
//! adds publications and subscriptions by channel URI. A [`Publication`]
//! offers or claims with `Result<Accepted, OfferError>`; a
//! [`Subscription`] polls its stream or the images of a network channel.
//!
//! The shape of SPEC §10, against [`Error`]:
//!
//! ```no_run
//! # #[cfg(target_os = "linux")]
//! # fn main() -> Result<(), karyos::Error> {
//! use karyos::{
//!     Client, Context, IdleStrategy, Lane, MessageLength, MessageLimit, OfferError, StreamId,
//! };
//!
//! let ctx = Context::builder()
//!     .dir("/dev/shm/karyos")
//!     .idle_strategy(IdleStrategy::BusySpin)
//!     .build()?;
//! let mut client = Client::connect(ctx)?;
//!
//! // Publish
//! let mut orders = client.add_exclusive_publication("karyos:ipc?lanes=2", StreamId::new(1001))?;
//! let encoded = [0u8; 64];
//! let lane = Lane::try_new(1).expect("a lane below Lane::COUNT");
//! match orders.offer_on(lane, &encoded) {
//!     Ok(accepted) => { /* lane and position, accepted locally */ }
//!     Err(OfferError::BackPressured) => { /* retry or drop */ }
//!     Err(OfferError::Gated) => { /* kill switch is closed */ }
//!     Err(e) => return Err(e.into()),
//! }
//!
//! // Encode in place; dropping an uncommitted claim aborts its block
//! let mut claim = orders.try_claim(MessageLength::try_new(64)?)?;
//! claim.payload().copy_from_slice(&encoded);
//! let accepted = claim.commit()?;
//!
//! // Subscribe
//! let mut md = client.add_subscription("karyos:ipc", StreamId::new(2001))?;
//! md.poll(|payload, _info| drop(payload), MessageLimit::new(16))?;
//! # let _ = accepted;
//! # Ok(())
//! # }
//! # #[cfg(not(target_os = "linux"))]
//! # fn main() {}
//! ```
//!
//! [`embedded`] holds the low-level API the driver, the benchmarks and
//! the simulator use: the client conductor and the per-lane handles with
//! their outcome enums. It is not part of this facade's supported surface
//! (owner decision D83 of 2026-12-05).
//!
//! # The Archive and the Cluster
//!
//! Two features, both off by default, add the client side of the Archive
//! and of the Cluster (SPEC §14, ADR-0007, karyos#1427). Without them the
//! facade depends on `karyos-client` and `thiserror` alone, and a product
//! compiles neither.
//!
//! - `archive` adds `karyos::archive`: the Archive's client a product or a
//!   language binding needs to list an Archive's recordings and replay
//!   them, the calls the C ABI's `karyos_archive_*` wrap. Its errors are
//!   variants of [`Error`].
//! - `cluster` adds `karyos::cluster`: the Cluster's client, the calls the
//!   C ABI's `karyos_cluster_client_*` wrap, and none of the node, the
//!   consensus core or the administration. It is alpha, with no
//!   compatibility promise yet. Its errors are variants of [`Error`].
//!
//! Every type a signature of the two modules names is exported by them or
//! by the facade, as for the rest of it (below).
//!
//! # Concurrent publication
//!
//! [`Client::add_concurrent_publisher`] registers one writer of a
//! concurrent IPC stream and gives a [`ConcurrentPublisher`]; its claims
//! are [`ConcurrentPublisherClaim`]s. Both are supported surface
//! (ADR-0140, owner decision D133 of 2026-12-22, karyos#1480). Their
//! results are those of a [`Publication`]: [`Accepted`], which is local
//! acceptance only, or the [`OfferError`] of the one attempt made. The
//! handle of [`Client::add_concurrent_publication`] stays in
//! [`embedded`], outside the supported surface.
//!
//! # Conflated views
//!
//! [`Client::add_conflated_subscription`] gives a
//! [`ConflatedSubscription`]: a view of a stream's keyed table that
//! delivers each changed key's latest value. Every type the view's
//! signatures name is exported here, so a crate on the facade uses one,
//! or implements `karyos-archive`'s `ConflatedSource` for a view of its
//! own, with no `karyos-sys` dependency (karyos#1350):
//! [`ConflationConfig`] and the [`ConflationShape`] its publications
//! check, [`ConflatedPollReport`], [`ReaderCounts`], [`ConflationError`],
//! [`ViewClosed`] and the [`ViewTerminal`] it is made of, and the counter
//! types of [`ConflatedSubscription::with_counters`]:
//! [`ClientCounterHandle`], [`CounterKind`] and [`CounterError`].
//!
//! One type is not: [`ConflatedSubscription::new`] takes the driver's
//! table reader, which the facade does not export. A view on the facade
//! comes from a client of a driver that conflates the stream.
//!
//! # Testing a product on the real path
//!
//! A product tests what it does with a conflated view at two levels
//! (owner decision D81 of 2026-12-05, karyos#1350). At the unit level it
//! implements `karyos-archive`'s `ConflatedSource` for a double of its
//! own, as `tests/conflated_surface.rs` of this crate does. At the
//! acceptance level it runs the `karyosd` of the release it pins as a
//! child process and attaches with `Client::connect`: the daemon
//! conflates a stream given `--conflation`, an ordinary publication
//! writes it, each offer naming its key with
//! [`OfferOptions::with_reserved_value`], and
//! [`Client::add_conflated_subscription`] gives the view.
//! `quantstratum-docs: karyos/design/product-acceptance-harness.md` has
//! the steps (directories, start, readiness, stop) and the limits, and
//! `crates/karyos-tools/tests/karyosd_product_harness.rs` follows them
//! with two IPC streams, one conflated stream and a recording group
//! Gateway.
//!
//! Not supported for it: [`embedded`], and a driver in the product's
//! process. A harness writes the type of the client `Client::connect`
//! returns as `Client<RemoteClient>` (on Linux; karyos#1385).
//!
//! # Every type a signature names
//!
//! A crate that depends on this facade alone can write every type that a
//! signature of an item exported here names (karyos#1357), the methods of
//! the one type exported by its name only excepted (below): what a poll
//! reports ([`Skipped`] with its
//! [`SkipReason`], [`RejoinOutcome`], [`JoinLoss`]), a rejoin over an
//! Archive's replays ([`ReplayProvider`], [`Replay`],
//! [`RejoiningSubscription`], [`MergeError`]), a delivery outcome
//! ([`OutcomeRecord`]), a trace context ([`TraceExtension`]), the
//! validated trace a message carries ([`MessageTrace`], karyos#1463),
//! and the payloads of [`ClientError`] ([`SysError`], [`OutcomeError`],
//! [`ErrorCode`]; on Linux `AttachError`). So is the term storage of a
//! handle, the `T` of a [`Publication`] and a [`Subscription`]:
//! [`HeapTerms`] in process, [`SharedTerms`] for a client of a driver in
//! another process, and the sealed [`TermBytes`] both implement. Generic
//! code writes it as `C::Terms` of its [`Connection`].
//! `scripts/check-facade-surface.py`, which `make pre-push` runs, fails
//! when a signature names a type that is not exported.
//!
//! Four of those types are exported only in [`embedded`], which is not
//! part of the supported surface, because their own API is at the level
//! of `karyos-sys` (it names the log buffer and other types this facade
//! does not export): the per-lane handles that [`Publication`],
//! [`Subscription`] and [`Replay`] name ([`embedded::ClientPublication`],
//! [`embedded::ClientSubscription`]), the connection of an in-process
//! [`Client`] ([`embedded::ClientConductor`]) and the concurrent
//! publication of [`Client::add_concurrent_publication`]
//! ([`embedded::ClientConcurrentPublication`]). They can be written;
//! their own API is not supported. The check lists the four and fails on
//! a signature that names any other type of that module.
//!
//! One type is exported at the top level by its name only: the
//! connection of a client of a driver in another process, the `C` of the
//! [`Client`] that `Client::connect` returns (`RemoteClient`, on Linux;
//! owner decision of 2026-12-06, karyos#1385). Its name is supported, so
//! that `Client<RemoteClient>` can be written; it is used through
//! [`Client`], and its own methods are not part of the supported surface
//! (they name the conductor's and the protocol's types, which this facade
//! does not export). The check names it as the one type whose own API it
//! does not read.
//!
//! # Versions
//!
//! [`CORE_VERSION`] is the core release this facade was built from, and
//! [`PROTOCOL_VERSION`] the admission protocol version its client
//! announces to a driver (R-CORE-33, karyos#752). They are the values the
//! C ABI publishes as `KARYOS_PROTOCOL_VERSION` and a `libkaryos`
//! package's manifest as `core_version` and `protocol_version`, readable
//! at run time without the C ABI:
//!
//! ```
//! let release: &str = karyos::CORE_VERSION;
//! let protocol: u64 = karyos::PROTOCOL_VERSION;
//! assert!(!release.is_empty() && protocol > 0);
//! ```

/// A counting global allocator for test profiles (feature `alloc-count`;
/// R-CORE-48, karyos#918): a product-layer test binary installs it and
/// checks that a call allocates nothing, with no `unsafe` of its own and
/// no internal crate.
///
/// The test binary installs it once, then checks each call; the first
/// count is a positive control proving the allocator is installed:
///
/// ```
/// use karyos::alloc_count::{CountingAllocator, count};
///
/// #[global_allocator]
/// static ALLOCATOR: CountingAllocator = CountingAllocator;
///
/// fn main() {
///     let ((), operations) = count(|| drop(std::hint::black_box(Box::new(1u64))));
///     assert_eq!(operations, 2, "one allocation and one free");
///
///     let mut values: Vec<u64> = Vec::with_capacity(4);
///     let ((), operations) = count(|| values.push(1));
///     assert_eq!(operations, 0, "the push allocated, reallocated or freed");
/// }
/// ```
///
/// # The contract
///
/// - **What counts.** [`count`](alloc_count::count) runs a call and returns
///   the number of allocations, reallocations and frees the **calling
///   thread** made during it; [`count_allocations`](alloc_count::count_allocations)
///   counts allocations and reallocations alone, for a call that may free
///   what it retires but must not allocate. `alloc` and `alloc_zeroed` are
///   allocations, `realloc` is one reallocation (never an allocation plus a
///   free), `dealloc` is a free. Another thread's operations are never
///   counted, so tests running in parallel do not disturb each other; a
///   call that hands work to another thread does not count that work.
/// - **Installing.** The counts are meaningful only when
///   [`CountingAllocator`](alloc_count::CountingAllocator) is the binary's
///   `#[global_allocator]`; otherwise every count is 0. It forwards every
///   operation to the system allocator unchanged.
/// - **Reset.** Each `count` starts at 0; nothing carries over between
///   counts, and there is nothing to uninstall: outside a `count`, the
///   allocator only forwards.
/// - **Nesting.** Not supported: an inner `count` resets the thread's
///   count when it starts and stops counting when it ends, so the outer
///   count then misses the calls before and after it. Count one call at a
///   time.
/// - **Panics.** A panic in the call stops the counting (the thread is
///   disarmed as the panic unwinds) and propagates; no count is returned.
/// - **Production.** Unsupported: the feature is for test binaries. When
///   installed, every operation reads two thread-local flags and loads one
///   process-wide atomic flag (the multi-thread window of `karyos-sys`,
///   which this surface does not expose); while a `count` runs on the
///   thread it also updates thread-local counters. The two process-wide
///   window counters are updated only while that window is open and the
///   thread is enrolled in it, which this surface cannot do, so a count
///   made through it never updates them.
///
/// The surface mirrors `karyos-sys`'s `alloc_count` (the ADR-0008
/// mechanism the core's own tests use) with these items only; its
/// multi-thread `window` and byte counts are not part of it.
#[cfg(feature = "alloc-count")]
pub mod alloc_count {
    pub use karyos_sys::alloc_count::{CountingAllocator, count, count_allocations};
}

/// The core release this facade was built from: the workspace version,
/// such as `0.1.0-alpha.2` (R-CORE-33, karyos#752).
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Why an attach failed: the payload of [`ClientError::Attach`].
#[cfg(target_os = "linux")]
pub use karyos_client::AttachError;
pub use karyos_client::PROTOCOL_VERSION;
/// The connection of a client of a driver in another process: the `C` of
/// the [`Client`] that `Client::connect` returns, so that a product
/// writes `Client<RemoteClient>` (on Linux; karyos#1385).
///
/// Exported by its name only: the supported use is through [`Client`].
/// Its own methods are not part of the supported surface; they name the
/// conductor's and the protocol's types, which this facade does not
/// export.
#[cfg(target_os = "linux")]
pub use karyos_client::RemoteClient;
pub use karyos_client::{
    Aborted, Accepted, Claim, Client, ClientCounterHandle, ClientError, ConcurrentPublisher,
    ConcurrentPublisherClaim, ConductorError, ConflatedBudget, ConflatedLimits, ConflatedOptions,
    ConflatedPollReport, ConflatedSubscription, ConflatedValue, ConflationConfig, ConflationError,
    ConflationShape, Connection, Context, ContextBuilder, CounterError, CounterKind, ErrorCode,
    Freshness, GapReason, HeapTerms, IdleStrategy, ImageChange, ImageEnd, ImageStop, JoinLoss,
    Lane, LayoutError, MergeError, MessageInfo, MessageLength, MessageLimit, MessageTrace,
    NetworkAdmission, NotRejoinable, OfferError, OfferOptions, OutcomeError, OutcomeKind,
    OutcomeRecord, Overrun, PollError, PollSummary, ProtocolError, Publication,
    PublicationIdentity, PublicationRoles, ReaderCounts, ReceiverIdentity, RejoinOutcome,
    RejoinPolicy, RejoiningSubscription, Replay, ReplayFallbackReason, ReplayProvider,
    ReplayRequest, ReplayStatus, ReplayStop, ReplayTargetSubscriber, ReplayUnavailable, Roles,
    ScheduleError, SealReason, Secondary, SecondaryOutcome, SharedTerms, SkipReason, Skipped,
    SnapshotFailed, SnapshotSource, Strategy, StreamId, SubscriberRole, Subscription,
    SubscriptionError, SubscriptionLanes, SubscriptionOptions, SubscriptionPoll, SysError,
    TermBytes, TraceExtension, TracePointHandle, UnknownCode, ViewClosed, ViewTerminal,
};

/// The low-level client API: the conductor and the per-lane handles with
/// their outcome enums, for embedded use and the tools built on them.
///
/// Not part of the supported surface of this facade (owner decision D83 of
/// 2026-12-05). `Aborted`, `ConductorError` and `Overrun` are also
/// exported at the top level, which is their supported path.
pub mod embedded {
    pub use karyos_client::{
        Aborted, ClaimOutcome, ClientClaim, ClientConcurrentClaim, ClientConcurrentPublication,
        ClientConductor, ClientPublication, ClientSubscription, CommitOutcome, Completion,
        ConcurrentClaimOutcome, ConcurrentOfferOutcome, ConductorError, ConductorPoll,
        OfferOutcome, Outcome, Overrun,
    };
}

/// The Archive's client (feature `archive`; SPEC §14, ADR-0007,
/// karyos#1427): what a product or a language binding needs to list the
/// recordings of an Archive and replay them, over its control streams.
///
/// [`ArchiveConnection::open`](crate::archive::ArchiveConnection::open) opens
/// the control streams ([`ControlStreams`](crate::archive::ControlStreams)) on a
/// [`Client`]. Their two transports drive a
/// [`RecordingLister`](crate::archive::RecordingLister), which pages the catalog
/// ([`ListPoll`](crate::archive::ListPoll),
/// [`ListedRecording`](crate::archive::ListedRecording)), and a
/// [`Replayer`](crate::archive::Replayer), which starts and stops replays
/// ([`ReplaySpec`](crate::archive::ReplaySpec),
/// [`ReplayerEvent`](crate::archive::ReplayerEvent)); a replay arrives on its
/// target stream, which the client subscribes to. These are the calls the
/// C ABI's `karyos_archive_connect`, `_list`, `_replay`, `_stop_replay`
/// and `_close` wrap. [`ArchiveClient`](crate::archive::ArchiveClient) is the
/// [`ReplayProvider`] a [`RejoiningSubscription`] rejoins through.
///
/// A binding gets its control streams from its facade [`Client`], and
/// names nothing of [`embedded`]:
///
/// ```no_run
/// # #[cfg(target_os = "linux")]
/// # fn main() -> Result<(), karyos::Error> {
/// use karyos::archive::{ArchiveConnection, ControlStreams, ListPoll, ListerConfig, RecordingLister};
/// use karyos::{Client, Context};
/// use std::time::{Duration, Instant};
///
/// let mut client = Client::connect(Context::builder().dir("/dev/shm/karyos").build()?)?;
/// // The Archive's request and response streams, as karyosd's --archive-control names them.
/// let control = ControlStreams::new(100, 101);
/// let (requests, responses) = ArchiveConnection::open(&mut client, control)?.into_transports();
/// let mut lister = RecordingLister::new(ListerConfig::new(1), requests, responses);
/// lister.start();
/// // Bound the wait for the Archive's answer.
/// let deadline = Instant::now() + Duration::from_secs(5);
/// let listing: Result<_, String> = loop {
///     let _ = client.poll();
///     match lister.poll() {
///         ListPoll::Done(listing) => break Ok(listing),
///         // The Archive refused a page: the lister is idle again.
///         ListPoll::Refused { code, message } => break Err(format!("{code:?}: {message}")),
///         _ if Instant::now() >= deadline => break Err("the Archive did not answer".into()),
///         _ => std::thread::yield_now(),
///     }
/// };
/// # let _ = listing;
/// # Ok(())
/// # }
/// # #[cfg(not(target_os = "linux"))]
/// # fn main() {}
/// ```
///
/// Two types its signatures name are exported only in [`embedded`], as
/// for the rest of the facade, and a binding never writes either: the
/// concurrent publication inside [`Requests`](crate::archive::Requests),
/// which [`ArchiveConnection::open`](crate::archive::ArchiveConnection::open)
/// makes, and the subscription a
/// [`ReplayTargets`](crate::archive::ReplayTargets) returns, which the
/// rejoin takes.
///
/// The Archive itself (its agent, storage, integrity journals, retention
/// and replication) is not part of the facade: it stays in
/// `karyos-archive`.
#[cfg(feature = "archive")]
pub mod archive {
    pub use karyos_archive::catalog::{FailKind, SourceIncarnation, Stop, StopReason};
    pub use karyos_archive::client::connection::{
        ArchiveConnection, ControlStreams, OpenError, Requests, Responses,
    };
    pub use karyos_archive::client::list::{
        ListPoll, ListedRecording, ListerConfig, Listing, RecordingLister,
    };
    pub use karyos_archive::client::replay::{
        ReplaySpec, Replayer, ReplayerConfig, ReplayerError, ReplayerEvent, RequestId,
    };
    pub use karyos_archive::client::{
        ArchiveClient, ClientConfig, ConfigError, ControlRequests, ControlResponses, ReplayTargets,
    };
    pub use karyos_archive::control::{
        MAX_CHANNEL, MAX_LIST_COUNT, MAX_SCALE_PPM, RecordingState, ReplayRate, ResponseCode,
    };
    pub use karyos_archive::segment::{AttributeRead, Geometry, HeaderProblem, SegmentError};
}

/// The Cluster's client (feature `cluster`; SPEC §14, ADR-0007,
/// karyos#1427). **Alpha, with no compatibility promise yet.**
///
/// [`ClusterClient`](crate::cluster::ClusterClient) is a client's side of a
/// Cluster session, independent of the transport: the calls the C ABI's
/// `karyos_cluster_client_*` wrap. A client opens with
/// [`ClusterClient::new`](crate::cluster::ClusterClient::new) and
/// [`registered`](crate::cluster::ClusterClient::registered), sends with
/// [`submit`](crate::cluster::ClusterClient::submit) and
/// [`retry`](crate::cluster::ClusterClient::retry), each of which returns the
/// [`Send`](crate::cluster::Send) to offer on a [`Publication`], and is answered
/// through [`replied`](crate::cluster::ClusterClient::replied) and
/// [`timed_out`](crate::cluster::ClusterClient::timed_out), which report
/// [`Event`](crate::cluster::Event)s. It follows a failover across generations
/// with [`leader_changed`](crate::cluster::ClusterClient::leader_changed) and
/// [`generation`](crate::cluster::ClusterClient::generation).
///
/// The client does no I/O: a binding carries its sends and the cluster's
/// answers on a facade [`Publication`] and [`Subscription`], in an
/// encoding of its own that its cluster's ingress reads (the C ABI's
/// client leaves this to its caller the same way):
///
/// ```no_run
/// use karyos::cluster::{Accepted, ClusterClient, ClusterId, DedupConfig, Event, Key, Registered, Reply, Send, Stamp};
/// use karyos::{Lane, MessageLimit, Publication, Subscription, TermBytes};
/// # fn encode(_: &Send) -> [u8; 64] { [0; 64] }
/// # fn decode(_: &[u8]) -> (Key, Stamp, Reply) { unimplemented!() }
///
/// fn session<T: TermBytes>(requests: &mut Publication<T>, answers: &mut Subscription<T>) -> Result<(), karyos::Error> {
///     let (cluster, mut events) = (ClusterId([1; 32]), |_: Event| {});
///     let mut client = ClusterClient::new(7, Some(1), Accepted::only(cluster));
///     client.registered(Registered::new(1, DedupConfig::default()), Stamp { cluster, generation: 1 }, &mut events)?;
///     let send = client.submit()?;
///     requests.offer_on(Lane::ZERO, &encode(&send))?;
///     answers.poll(|bytes, _| { let (key, from, reply) = decode(bytes); client.replied(key, from, reply, &mut events) }, MessageLimit::new(16))?;
///     client.leader_changed(Some(2), Stamp { cluster, generation: 2 }, &mut events);
///     Ok(())
/// }
/// ```
///
/// The node, the consensus core, the service container and the
/// administration are not part of the facade: they stay in
/// `karyos-cluster`.
#[cfg(feature = "cluster")]
pub mod cluster {
    pub use karyos_cluster::client::{
        Accepted, Answer, ClusterClient, Delivery, Event, Key, RegisterError, Reply, Send, Stamp,
        SubmitError,
    };
    pub use karyos_cluster::cluster_identity::ClusterId;
    pub use karyos_cluster::dedup::{DedupConfig, Registered, Request};
    pub use karyos_cluster::service::{ActiveVersion, CoreRefusal};
}

/// The clocks of timed publications (TT-2): [`now`](crate::schedule::now)
/// reads the clock a [`ClockDomain`](crate::schedule::ClockDomain) names,
/// the clock a timed offer's requested time is read in.
pub mod schedule {
    pub use karyos_client::schedule::{ClockDomain, now};
}

/// Every error of the public Karyos API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A client error.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// An offer, a claim or a commit was not accepted.
    #[error(transparent)]
    Offer(#[from] OfferError),
    /// A poll failed after possibly delivering messages.
    #[error(transparent)]
    Poll(#[from] PollError),
    /// A client conductor request could not be submitted (the low-level
    /// API; the facade reports it as `ClientError::Conductor`).
    #[error(transparent)]
    Conductor(#[from] ConductorError),
    /// A facade subscription's poll failed or the subscription is closed.
    #[error(transparent)]
    Subscription(#[from] SubscriptionError),
    /// An Archive's control streams could not be opened (feature
    /// `archive`).
    #[cfg(feature = "archive")]
    #[error(transparent)]
    ArchiveOpen(#[from] archive::OpenError),
    /// A replay could not be requested (feature `archive`).
    #[cfg(feature = "archive")]
    #[error(transparent)]
    Replay(#[from] archive::ReplayerError),
    /// An Archive client's settings were refused (feature `archive`).
    #[cfg(feature = "archive")]
    #[error(transparent)]
    ArchiveConfig(#[from] archive::ConfigError),
    /// A Cluster request could not be sent (feature `cluster`).
    #[cfg(feature = "cluster")]
    #[error(transparent)]
    ClusterSubmit(#[from] cluster::SubmitError),
    /// A Cluster session's registration was refused (feature `cluster`).
    #[cfg(feature = "cluster")]
    #[error(transparent)]
    ClusterRegister(#[from] cluster::RegisterError),
}
