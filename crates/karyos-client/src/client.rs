// SPDX-License-Identifier: Apache-2.0

//! The application facade of SPEC §10 (W7): a [`Client`] that names
//! channels by URI and blocks on the control path.
//!
//! ```no_run
//! # #[cfg(target_os = "linux")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use karyos_client::{Client, Context, MessageLimit, StreamId};
//!
//! let ctx = Context::builder().dir("/dev/shm/karyos").build()?;
//! let mut client = Client::connect(ctx)?;
//! let mut orders =
//!     client.add_exclusive_publication("karyos:ipc", StreamId::new(1001))?;
//! let _ = orders.offer(b"order")?;
//! let mut md = client.add_subscription("karyos:ipc", StreamId::new(2001))?;
//! md.poll(|payload, _info| drop(payload), MessageLimit::new(16))?;
//! client.poll();
//! # Ok(())
//! # }
//! # #[cfg(not(target_os = "linux"))]
//! # fn main() {}
//! ```
//!
//! A client has one of two connections:
//!
//! - **Remote** (`Client::connect`, Linux): it attaches to the driver
//!   whose admission socket is in the context's directory. Its streams are
//!   shared terms, `karyos:udp` ones included: the driver's network
//!   publications and images are regions the client fetches.
//! - **In process** ([`Client::with_conductor`]): a conductor of an
//!   embedded driver that the application drives itself, on another
//!   thread (`EmbeddedDriver::do_work` or its agents). A driver driven on
//!   the caller's thread cannot answer while a control call waits: the call
//!   returns [`ClientError::Timeout`] at the context's timeout. The plain
//!   [`ClientConductor`] with its own `poll` stays the API for a driver
//!   driven on the same thread.
//!
//! Control calls (`add_*`) submit one request and serve the connection,
//! idling with the context's [`IdleStrategy`], until it completes or the
//! context's timeout passes. [`Client::poll`] serves the connection
//! without waiting: the application calls it regularly, as the remote
//! cutovers, the heartbeats and the images of network subscriptions are
//! served there.
//!
//! A `karyos:ipc` subscription reads the only stream of its id: lane 0,
//! or every lane the stream configures
//! ([`SubscriptionLanes::Every`]). A
//! `karyos:udp` subscription reads the images the driver announces for it
//! (`ImageAvailable`), each attached by its registration as it arrives
//! and dropped when it retires (`ImageUnavailable`), and polls them in
//! turn: a fan-in over every image of the stream, images of one alias
//! from several sources included (`quantstratum-docs:
//! karyos/design/per-source-images.md`, D2-4). Two images of one alias
//! share their session id, which is all a stop or a failed poll names of
//! its image. At most [`Context::max_images`] images are attached;
//! another is refused and counted ([`Subscription::images_refused`]),
//! never dropped silently.
//! [`Client::add_subscription`] takes a required reader that rejoins at
//! the head; [`Client::add_subscription_with`] names the role and rejoin
//! policy ([`SubscriptionOptions`]), which each image of a network
//! subscription takes too. Role and policy by URI are a follow-up.
//!
//! A lap of the client's broadcast receiver loses what was broadcast
//! meanwhile: the network subscriptions are then closed with
//! [`ClientError::EventsLost`], as their images can no longer be tracked,
//! and the answer to a control call waiting at that moment may be lost
//! too: the call then returns [`ClientError::Timeout`] or
//! [`ClientError::Unknown`], and the facade cannot release what it
//! granted, which stays held until the client leaves.
//! `ClientError::Attach` exists on Linux only, where remote clients do.

use karyos_protocol::roles::{PublicationRoles, ReceiverIdentity};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use karyos_protocol::cnc::{ErrorCode, Event, StreamId, StreamKey, SubscriberRole};
use karyos_sys::term_bytes::TermBytes;
use thiserror::Error;

use crate::aggregate::{AggregateSubscription, Leftover};
use crate::concurrent::ClientConcurrentPublication;
use crate::conductor::{
    ClientConductor, Completion, ConductorError, ConductorPoll, EVENT_QUEUE, Outcome,
};
use crate::conflated_subscription::{ConflatedOptions, ConflatedSubscription};
use crate::counter::{ClientCounterHandle, CounterKind, TracePointHandle};
use crate::error::ClientError;
use crate::publication::ClientPublication;
use crate::subscription::{
    ClientSubscription, MessageInfo, MessageLimit, PollError, PollSummary, RejoinPolicy,
};

mod publish;
mod rejoin;
mod targets;

pub use publish::{
    Accepted, Claim, ConcurrentPublisher, ConcurrentPublisherClaim, MessageLength, MessageTrace,
    OfferError, OfferOptions, Publication,
};
pub use rejoin::{NotRejoinable, RejoiningSubscription};
pub use targets::ReplayTargetSubscriber;

/// Default wait of a control call.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default most images a network subscription attaches at once.
pub const DEFAULT_MAX_IMAGES: usize = 8;

/// Default most requests in flight on a client's conductor.
pub const DEFAULT_MAX_PENDING: usize = 64;

/// How a subscription reads ([`Client::add_subscription_with`]): its
/// role, what follows an overrun, and which lanes of its stream, or of a
/// network subscription's images, it reads. The default is what
/// [`Client::add_subscription`] takes: a required reader of the first
/// lane, rejoining at the head.
/// A network subscription, and a subscription of every lane, refuse a
/// snapshot policy (or a replay whose secondary is one) with
/// [`ClientError::InvalidOptions`]: each image, and each lane, takes a
/// copy of the policy, and a snapshot source serves one subscription.
#[derive(Debug)]
#[non_exhaustive]
pub struct SubscriptionOptions {
    /// Required (bounds its publisher, never lapped), optional or observer
    /// (lapped when behind; SPEC.md §4).
    pub role: SubscriberRole,
    /// What follows an overrun of an optional or observer reader; accepted
    /// and never used for a required one.
    pub rejoin: RejoinPolicy,
    /// Which lanes the subscription reads
    /// ([`SubscriptionOptions::with_lanes`]).
    pub lanes: SubscriptionLanes,
}

/// Which lanes a subscription reads (SPEC.md §7.4, karyos#1433).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SubscriptionLanes {
    /// Lane 0 alone, the most urgent: what a subscription reads unless it
    /// asks for more. What a publisher offers on another lane is not
    /// delivered to it.
    #[default]
    First,
    /// Every lane: of each image of a `karyos:udp` subscription, or of the
    /// stream of a `karyos:ipc` one. Each lane keeps its own order; a poll
    /// serves the lanes of an image, or of the stream, in deficit round
    /// robin order over their frames, lane 0 first, each lane with a
    /// quantum of four of its largest frames, and no order is promised
    /// between two messages of different lanes.
    Every,
}

impl Default for SubscriptionOptions {
    /// A required reader that rejoins at the head.
    fn default() -> Self {
        Self::new(SubscriberRole::Required, RejoinPolicy::default())
    }
}

impl SubscriptionOptions {
    /// Options of `role` and `rejoin`.
    #[must_use]
    pub fn new(role: SubscriberRole, rejoin: RejoinPolicy) -> Self {
        Self {
            role,
            rejoin,
            lanes: SubscriptionLanes::First,
        }
    }

    /// The same options, reading `lanes`. With
    /// [`SubscriptionLanes::Every`] a `karyos:udp` subscription attaches
    /// every lane of each image: as many as its URI names (`lanes=`), or
    /// as the image has when the URI names none. An image is handed to
    /// the subscription once all its lanes are attached, or not at all,
    /// so it delivers each lane from that lane's join.
    ///
    /// What the subscription then reports, lane by lane:
    ///
    /// - each message names its lane ([`MessageInfo::lane`]) and its
    ///   position in that lane;
    /// - an image's attach is one image change, naming lane 0, and a
    ///   lane's join loss is a change naming that lane;
    /// - a poll that reports more than deliveries (an overrun, a skipped
    ///   range, a lane's end) names the lane ([`ImageStop::lane`]). A
    ///   poll says one lane's report. A lane with a report is read no
    ///   further until a poll has said it, while that poll serves the
    ///   other lanes, and the reports are said in turn, starting after
    ///   the lane named last: none is dropped, and a lane that reports at
    ///   every poll starves no other;
    /// - an image's retirement is one image change, naming lane 0 with
    ///   that lane's end. Unless every lane ended at a clean end of
    ///   stream, one more change follows per further lane, in lane order:
    ///   the same image, retired, naming that lane and carrying its end.
    ///
    /// With [`SubscriptionLanes::Every`] a `karyos:ipc` subscription
    /// attaches every lane its stream configures, all of them or none. A
    /// URI that names a count (`lanes=`) names the stream's: another
    /// count is refused ([`ClientError::Refused`] with `LaneMismatch`,
    /// its detail the lanes the stream configures) and nothing stays
    /// attached. It is one stream, with no image:
    ///
    /// - each message names its lane and its position in that lane;
    /// - a poll that reports more than deliveries for one lane (an
    ///   overrun, a skipped range, an aborted block, that lane's end)
    ///   names the lane
    ///   ([`ImageStop::lane`]), one lane a poll and in turn, as an
    ///   image's, so each lane's report is some poll's and none is
    ///   dropped. A lane that ended leaves the other lanes reading;
    /// - a lane's end is also an image change
    ///   ([`Subscription::next_image_change`]): `image_id` 0, which no
    ///   image has, that lane, retired, with the lane's end when it ended
    ///   at a seal;
    /// - a lane that fails (an error the poll of a subscription of one
    ///   lane would return) fails the subscription's poll, after what the
    ///   other lanes delivered in it, and the subscription is over, as a
    ///   failed subscription of one lane is: each later poll returns that
    ///   error and neither delivers nor reports anything of any lane. The
    ///   error names the lane ([`PollError::lane`]) and its summary counts
    ///   deliveries alone: a report another lane had not had said yet is
    ///   not said, and no image change is queued for the failed lane. In
    ///   the poll in which it fails, the lanes still open give up their
    ///   readers, which let go of their publishers in that poll: a
    ///   required reader does not go on holding its publisher while the
    ///   failed subscription is kept, polled again or not, and neither
    ///   does the cell of a successor that a reconfiguration under way
    ///   had offered the lane. The readers'
    ///   memory is freed by the client's next service after a poll could
    ///   hand it over, or with the subscription. The same holds of the
    ///   lanes of an image, whose
    ///   retirement then carries no end for the lanes released so;
    /// - once every lane has ended the subscription is over: each later
    ///   poll reports the end of lane 0 with no lane, as the poll of a
    ///   subscription of one lane reports its stream's end;
    /// - each lane follows a reconfiguration of the stream to its
    ///   successor mapping, as a subscription of one lane does;
    /// - it cannot recover an overrun from an Archive
    ///   ([`Subscription::rejoin_with`] refuses it): a replay serves one
    ///   lane.
    #[must_use]
    pub fn with_lanes(mut self, lanes: SubscriptionLanes) -> Self {
        self.lanes = lanes;
        self
    }
}

/// How a control call waits between two services of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdleStrategy {
    /// Spin without yielding.
    BusySpin,
    /// Yield the thread.
    Yield,
    /// Sleep for the period.
    Sleep(Duration),
    /// Yield for the first 64 consecutive idle waits, then sleep 1 ms per
    /// wait; a service that served anything starts the count again. The
    /// driver agents' default (`quantstratum-docs: karyos/adr/0066`) and
    /// the C ABI's.
    YieldThenSleep,
}

/// The consecutive idle waits [`IdleStrategy::YieldThenSleep`] yields
/// before it sleeps, as the driver's agents do.
const YIELDS_BEFORE_SLEEP: u32 = 64;

/// The sleep of [`IdleStrategy::YieldThenSleep`] after its yields.
const YIELD_THEN_SLEEP_PERIOD: Duration = Duration::from_millis(1);

/// What one idle wait does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pause {
    Spin,
    Yield,
    Sleep(Duration),
}

impl IdleStrategy {
    /// The wait that follows `idle` earlier consecutive idle waits.
    fn pause(self, idle: u32) -> Pause {
        match self {
            Self::BusySpin => Pause::Spin,
            Self::Yield => Pause::Yield,
            Self::Sleep(period) => Pause::Sleep(period),
            Self::YieldThenSleep if idle < YIELDS_BEFORE_SLEEP => Pause::Yield,
            Self::YieldThenSleep => Pause::Sleep(YIELD_THEN_SLEEP_PERIOD),
        }
    }

    /// Waits once, after `idle` earlier consecutive idle waits.
    fn idle(self, idle: u32) {
        match self.pause(idle) {
            Pause::Spin => core::hint::spin_loop(),
            Pause::Yield => std::thread::yield_now(),
            Pause::Sleep(period) => std::thread::sleep(period),
        }
    }
}

/// A client's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    dir: Option<PathBuf>,
    idle: IdleStrategy,
    timeout: Duration,
    attach_timeout: Duration,
    max_pending: usize,
    max_images: usize,
}

impl Context {
    /// A builder with the defaults.
    #[must_use]
    pub fn builder() -> ContextBuilder {
        ContextBuilder {
            context: Self {
                dir: None,
                idle: IdleStrategy::YieldThenSleep,
                timeout: DEFAULT_TIMEOUT,
                // Resolved by `ContextBuilder::build`, from the builder's
                // own or the call timeout.
                attach_timeout: DEFAULT_TIMEOUT,
                max_pending: DEFAULT_MAX_PENDING,
                max_images: DEFAULT_MAX_IMAGES,
            },
            attach_timeout: None,
        }
    }

    /// The driver's directory, which holds its admission socket.
    #[must_use]
    pub fn dir(&self) -> Option<&std::path::Path> {
        self.dir.as_deref()
    }

    /// How a control call waits.
    #[must_use]
    pub fn idle_strategy(&self) -> IdleStrategy {
        self.idle
    }

    /// The longest wait of a control call, and, for a remote client, of
    /// each message on its session's socket once attached (a fetch, a
    /// `Detach`, the final `Leave`).
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The longest wait per message of `Client::connect`'s attach; the
    /// session's fetches then wait [`Self::timeout`]. The control call
    /// timeout unless set apart.
    #[must_use]
    pub fn attach_timeout(&self) -> Duration {
        self.attach_timeout
    }

    /// The most images a network subscription attaches at once.
    #[must_use]
    pub fn max_images(&self) -> usize {
        self.max_images
    }

    /// The most requests in flight on the client's conductor.
    #[must_use]
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }
}

/// Builds a [`Context`].
#[derive(Debug, Clone)]
pub struct ContextBuilder {
    context: Context,
    /// The attach timeout set apart from the control call timeout.
    attach_timeout: Option<Duration>,
}

impl ContextBuilder {
    /// The driver's directory (`Client::connect` requires it).
    #[must_use]
    pub fn dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.context.dir = Some(dir.into());
        self
    }

    /// How a control call waits ([`IdleStrategy::YieldThenSleep`] by default,
    /// ADR-0066).
    #[must_use]
    pub fn idle_strategy(mut self, idle: IdleStrategy) -> Self {
        self.context.idle = idle;
        self
    }

    /// The longest wait of a control call ([`DEFAULT_TIMEOUT`] by default),
    /// and, for a remote client, of each message on its session's socket
    /// once attached; the attach waits [`Self::attach_timeout`].
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.context.timeout = timeout;
        self
    }

    /// The longest wait per message of `Client::connect`'s attach, apart
    /// from a control call's ([`Self::timeout`] by default): the connection
    /// (a full listen backlog retried for it) and the bootstrap. A client
    /// whose calls time out fast need not attach as fast. Once attached,
    /// every message on the session's socket, a fetch of a grant's
    /// regions, a `Detach` or the final `Leave`, waits the call timeout.
    #[must_use]
    pub fn attach_timeout(mut self, timeout: Duration) -> Self {
        self.attach_timeout = Some(timeout);
        self
    }

    /// The most requests in flight ([`DEFAULT_MAX_PENDING`] by default).
    #[must_use]
    pub fn max_pending(mut self, max_pending: usize) -> Self {
        self.context.max_pending = max_pending;
        self
    }

    /// The most images a network subscription attaches at once
    /// ([`DEFAULT_MAX_IMAGES`] by default).
    #[must_use]
    pub fn max_images(mut self, max_images: usize) -> Self {
        self.context.max_images = max_images;
        self
    }

    /// The context.
    ///
    /// # Errors
    ///
    /// [`ClientError::InvalidContext`] for a zero timeout or attach
    /// timeout, pending bound or image bound, and for an image bound
    /// five times which overflows `usize`.
    pub fn build(self) -> Result<Context, ClientError> {
        let mut context = self.context;
        context.attach_timeout = self.attach_timeout.unwrap_or(context.timeout);
        if context.timeout.is_zero() {
            return Err(ClientError::InvalidContext {
                reason: "the timeout is zero",
            });
        }
        if context.attach_timeout.is_zero() {
            return Err(ClientError::InvalidContext {
                reason: "the attach timeout is zero",
            });
        }
        if context.max_pending == 0 {
            return Err(ClientError::InvalidContext {
                reason: "no request may be pending",
            });
        }
        if context.max_images == 0 {
            return Err(ClientError::InvalidContext {
                reason: "no image may be attached",
            });
        }
        // A network subscription queues `CHANGES_PER_IMAGE` times as many
        // image changes: one adoption's retirements, arrivals and a close's
        // drain.
        if context.max_images.checked_mul(CHANGES_PER_IMAGE).is_none() {
            return Err(ClientError::InvalidContext {
                reason: "too many images to queue their changes",
            });
        }
        // And the client keeps room for `RELEASES_PER_IMAGE` times as many
        // handles that its network subscriptions let go of ([`bin_reserve`]).
        if context.max_images.checked_mul(RELEASES_PER_IMAGE).is_none() {
            return Err(ClientError::InvalidContext {
                reason: "too many images to keep room for the handles they release",
            });
        }
        Ok(context)
    }
}

/// A failed subscription poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SubscriptionError {
    /// An image's poll failed after `delivered` messages of this poll.
    #[error("image poll failed after {delivered} messages: {error}")]
    Poll {
        /// The image's session id, for a network subscription.
        session_id: Option<i32>,
        /// The image's registration, for a network subscription
        /// (ADR-0089).
        image: Option<u64>,
        /// Messages delivered by this poll, the failed image's included.
        delivered: u32,
        /// The failure.
        error: PollError,
    },
    /// The subscription is closed.
    #[error(transparent)]
    Closed(ClientError),
}

/// What a subscription poll did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscriptionPoll {
    /// Messages delivered, over every image.
    pub delivered: u32,
    /// The image whose poll reported more than deliveries (an overrun, an
    /// abort, a skip, a seal or a revocation). A poll ends at the first
    /// image that reports what it reports once (an overrun it rejoined
    /// after, an abort, a skip, or, of an image read on every lane, one
    /// lane's end), so the next image's report is a later poll's and none
    /// is dropped. An end that every later poll reports again does not
    /// end the poll: the first such is kept, unless an image after it
    /// reports once, which is kept instead.
    pub stopped: Option<ImageStop>,
    /// A handle stopped at its mapping's seal without moving to its
    /// successor ([`Subscription::poll_adopted`] only): adopt, then poll
    /// again.
    pub stopped_at_seal: bool,
}

/// An image of a network subscription attached or retired, as
/// [`Subscription::image_changes`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageChange {
    /// The image's attach id: a session retired and announced again is
    /// another image. It is never 0 for an image; 0 is the change of a
    /// lane's end of a subscription of every lane of a `karyos:ipc`
    /// stream ([`SubscriptionLanes::Every`]), which has no image.
    pub image_id: u64,
    /// Its session.
    pub session_id: i32,
    /// Its lane: lane 0 for the image. Of an image read on every lane
    /// ([`SubscriptionLanes::Every`]), a join loss names the lane it is
    /// of, and a retirement reported lane by lane has one change per
    /// lane, each naming the lane whose end it carries.
    pub lane: karyos_sys::frame::Lane,
    /// Attached (`true`) or retired (`false`).
    pub available: bool,
    /// The image's registration, the driver's name for it (ADR-0089):
    /// stable for the image's life, unlike `image_id`, which is this
    /// client's attach id. `None` from a source that does not know it.
    pub registration: Option<u64>,
    /// How a retired image's stream ended, when it ended with a terminal
    /// seal: `None` for an attached image, and for one released unsealed
    /// (its client closed first).
    pub end: Option<ImageEnd>,
    /// The range of the image's lane its attach did not read (ADR-0100,
    /// `ImageJoinLoss`): the attach started above the lane's join. A change
    /// that carries it reports that loss, after the image's attach; every
    /// other change has `None`.
    pub join_loss: Option<JoinLoss>,
}

/// What an image's attach did not read (ADR-0100): it started at `to`,
/// above the lane's join `from`, so `[from, to)` was not delivered to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinLoss {
    /// The lane's join.
    pub from: u64,
    /// Where the reader started.
    pub to: u64,
}

impl JoinLoss {
    /// The loss of `[from, to)`: for sources other than a client's, and
    /// tests.
    #[must_use]
    pub const fn new(from: u64, to: u64) -> Self {
        Self { from, to }
    }
}

/// How a retired image's stream ended: its terminal seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageEnd {
    /// Why: [`SealReason::EndOfStream`] for a clean end (the source's
    /// EOS reached through a complete prefix),
    /// [`SealReason::ImageRetired`] for an image retired without one (its
    /// publisher timed out, or a lane lost a frame on the way).
    ///
    /// [`SealReason::EndOfStream`]: karyos_sys::log_buffer::SealReason::EndOfStream
    /// [`SealReason::ImageRetired`]: karyos_sys::log_buffer::SealReason::ImageRetired
    pub reason: karyos_sys::log_buffer::SealReason,
    /// The seal's stream position: nothing is committed at or after it.
    /// `None` while the seal is not positioned yet.
    pub position: Option<u64>,
}

impl ImageEnd {
    /// An end for `reason` at `position`: for sources other than a
    /// client's, and tests.
    #[must_use]
    pub const fn new(reason: karyos_sys::log_buffer::SealReason, position: Option<u64>) -> Self {
        Self { reason, position }
    }
}

impl ImageChange {
    /// A change of image `image_id` of session `session_id` on `lane`:
    /// for sources other than a client's, and tests.
    #[must_use]
    pub const fn new(
        image_id: u64,
        session_id: i32,
        lane: karyos_sys::frame::Lane,
        available: bool,
    ) -> Self {
        Self {
            image_id,
            session_id,
            lane,
            available,
            registration: None,
            end: None,
            join_loss: None,
        }
    }

    /// The change with an attach's join loss (ADR-0100).
    #[must_use]
    pub const fn with_join_loss(mut self, join_loss: Option<JoinLoss>) -> Self {
        self.join_loss = join_loss;
        self
    }

    /// The change with the image's `registration` (ADR-0089).
    #[must_use]
    pub const fn with_registration(mut self, registration: Option<u64>) -> Self {
        self.registration = registration;
        self
    }

    /// The change with a retired image's `end`.
    #[must_use]
    pub const fn with_end(mut self, end: Option<ImageEnd>) -> Self {
        self.end = end;
        self
    }
}

/// An image's poll that reported more than deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageStop {
    /// The image's session id, for a network subscription.
    pub session_id: Option<i32>,
    /// The image's lane, for a network subscription: lane 0, or, for a
    /// subscription of every lane ([`SubscriptionLanes::Every`]), the lane whose
    /// poll stopped. For a subscription of every lane of a `karyos:ipc`
    /// stream, the lane that reports; `None` once every lane has ended,
    /// when the stop is the subscription's own end, lane 0's.
    pub lane: Option<karyos_sys::frame::Lane>,
    /// The image's registration, for a network subscription (ADR-0089):
    /// it tells two images of one alias apart, which `session_id` does not.
    pub image: Option<u64>,
    /// The image's attach id, for a network subscription: what
    /// [`ImageChange::image_id`] names it by, where `image` is its
    /// registration (karyos#1455).
    pub image_id: Option<u64>,
    /// The gap the secondary policy was applied to, when this poll's
    /// recovery from a recording fell back (`summary.rejoin` is then a
    /// [`RejoinOutcome::ReplayFallback`]): the range lost in the end,
    /// which that overrun's first report, with
    /// [`RejoinOutcome::Replaying`], had not lost yet (karyos#1455).
    /// `None` for any other stop.
    ///
    /// [`RejoinOutcome::ReplayFallback`]: crate::RejoinOutcome::ReplayFallback
    /// [`RejoinOutcome::Replaying`]: crate::RejoinOutcome::Replaying
    pub fallen_back: Option<crate::subscription::Overrun>,
    /// Its poll's summary.
    pub summary: PollSummary,
}

/// Adds one to `count`; at its end it keeps its value (SPEC §14: checked,
/// never wrapped).
fn bump(count: &mut u64) {
    if let Some(next) = count.checked_add(1) {
        *count = next;
    }
}

/// What an image's poll says of the stop its summary reports.
#[derive(Debug, Clone, Copy)]
struct Reported {
    /// The lane it is of, for an image read on every lane.
    lane: Option<karyos_sys::frame::Lane>,
    /// Every later poll of the image reports it again.
    again: bool,
}

impl Reported {
    /// Of a stream's poll: its end (a seal, a revocation, a close by its
    /// rejoin policy) is reported again by every later poll, unless the
    /// same summary reports something once beside it.
    fn of_stream(summary: &PollSummary) -> Self {
        let ended = summary.closed.is_some()
            || summary.revoked.is_some()
            || summary.closed_by_overrun.is_some();
        let once =
            summary.overrun.is_some() || summary.aborted.is_some() || summary.skipped.is_some();
        Self {
            lane: None,
            again: ended && !once,
        }
    }
}

fn stopped(summary: &PollSummary) -> bool {
    summary.overrun.is_some()
        || summary.aborted.is_some()
        || summary.skipped.is_some()
        || summary.closed.is_some()
        || summary.revoked.is_some()
        || summary.closed_by_overrun.is_some()
}

mod sealed {
    pub trait Sealed {}
}

/// The held-back releases a client tries again per service at most
/// (karyos#1067).
const RELEASE_RETRIES: usize = 64;

/// What became of a released handle (karyos#1067).
#[doc(hidden)]
#[derive(Debug)]
#[non_exhaustive]
pub enum ReleaseOutcome<S> {
    /// Its removal is submitted.
    Submitted,
    /// Not submitted now: the command ring is full or the pending requests
    /// are at their limit; it is tried again.
    Retry(S),
    /// It can never be submitted, so it was dropped.
    Dropped,
}

impl<S> ReleaseOutcome<S> {
    fn of(result: Result<u64, (S, ConductorError)>) -> Self {
        match result {
            Ok(_) => Self::Submitted,
            Err((handle, ConductorError::Full | ConductorError::TooManyPending)) => {
                Self::Retry(handle)
            }
            Err((handle, _)) => {
                drop(handle);
                Self::Dropped
            }
        }
    }
}

/// A client's connection to its driver: a remote client or an in-process
/// conductor.
pub trait Connection: sealed::Sealed {
    /// The term storage of its handles.
    type Terms: TermBytes;

    /// Drains, without waiting, what this connection left behind on a
    /// timeout: a remote client's abandoned fetches (karyos#851). Nothing
    /// for an in-process conductor.
    #[doc(hidden)]
    fn drain_abandoned(&mut self) {}

    #[doc(hidden)]
    fn add_network_publication(&mut self, uri: &str, stream_id: i32)
    -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn add_network_concurrent_publication(
        &mut self,
        uri: &str,
        stream_id: i32,
    ) -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn add_network_subscription(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn network_admission(
        &self,
        registration: u64,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission>;

    #[doc(hidden)]
    fn network_subscription_endpoint_failed(&self, registration: u64) -> bool;

    #[doc(hidden)]
    fn add_network_publication_with_roles(
        &mut self,
        uri: &str,
        stream_id: i32,
        roles: &PublicationRoles,
    ) -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn add_network_subscription_as(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
        identity: ReceiverIdentity,
    ) -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn add_subscription(
        &mut self,
        stream: StreamKey,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError>;

    /// Attaches to lane `lane` of the aggregate of the `karyos:ipc`
    /// stream `stream`. A lane the stream does not configure is refused
    /// as an unknown stream.
    #[doc(hidden)]
    fn add_subscription_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError>;

    /// Attaches to lane `lane` of the image `image` of the alias `stream`
    /// (`quantstratum-docs: karyos/design/per-source-images.md`, D2-5).
    #[doc(hidden)]
    /// `parent` is the network subscription the image was announced to:
    /// the attach adopts its awaiting cell of that lane (ADR-0100). A lane
    /// the image does not have is refused as an unknown registration.
    fn add_image_subscription(
        &mut self,
        stream: StreamKey,
        image: u64,
        parent: u64,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError>;

    #[doc(hidden)]
    fn add_publication_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
    ) -> Result<u64, ConductorError>;

    /// Releases a publication handle the facade will not hand out: asks
    /// the driver to remove it, and returns whether that was sent. A
    /// removal that cannot be sent now (the command ring full, a handle
    /// this connection did not issue, a closed link) drops the handle
    /// instead: in process that ends its lease; for a remote client it
    /// detaches its export, and the driver keeps the publication, with no
    /// EOS, until the client ends. The facade counts these
    /// ([`Client::publication_releases_failed`]).
    #[doc(hidden)]
    fn release_publication(&mut self, publication: ClientPublication<Self::Terms>) -> bool;

    /// Releases a concurrent handle, as `release_publication` does an
    /// exclusive one: whether the removal was submitted.
    #[doc(hidden)]
    fn release_concurrent_publication(
        &mut self,
        publication: ClientConcurrentPublication<Self::Terms>,
    ) -> bool;

    #[doc(hidden)]
    fn remove_network_subscription(&mut self, registration: u64) -> Result<u64, ConductorError>;

    /// Releases an image's subscription handle the facade no longer reads:
    /// it is removed, so the driver forgets its registration. A removal
    /// that cannot be submitted now (the command ring full, the pending
    /// requests at their limit) hands the handle back to be tried again
    /// (karyos#1067: a dropped one kept the registration until the client
    /// ended); one that can never be submitted is dropped: in process that
    /// ends its lease, for a remote client it detaches its export.
    #[doc(hidden)]
    fn release_subscription(
        &mut self,
        subscription: ClientSubscription<Self::Terms>,
    ) -> ReleaseOutcome<ClientSubscription<Self::Terms>>;

    #[doc(hidden)]
    fn poll_into(&mut self, limit: usize, completions: &mut Vec<Completion>) -> ConductorPoll;

    #[doc(hidden)]
    fn events_into(&mut self, events: &mut Vec<Event>);

    #[doc(hidden)]
    fn events_dropped(&self) -> u64;

    #[doc(hidden)]
    fn laps(&self) -> u64;

    #[doc(hidden)]
    fn publication(&self, outcome: Outcome) -> Result<ClientPublication<Self::Terms>, ClientError>;

    #[doc(hidden)]
    fn concurrent_publication(
        &self,
        outcome: Outcome,
    ) -> Result<ClientConcurrentPublication<Self::Terms>, ClientError>;

    #[doc(hidden)]
    fn subscription(
        &self,
        outcome: Outcome,
    ) -> Result<ClientSubscription<Self::Terms>, ClientError>;

    /// Requests a view of `stream`'s conflation table. An in-process
    /// conductor submits it too, and its driver refuses it: an in-process
    /// view comes from the driver (`EmbeddedDriver::subscribe_conflated`).
    #[doc(hidden)]
    fn add_conflated_subscription(&mut self, stream: StreamKey) -> Result<u64, ConductorError>;

    /// Takes the view a conflated request granted.
    #[doc(hidden)]
    fn conflated_subscription(
        &self,
        outcome: Outcome,
        options: ConflatedOptions,
    ) -> Result<ConflatedSubscription, ClientError>;

    /// Requests a client counter cell of `type_id` with `label`, keyed to
    /// `stream` and `participant` (0 for none).
    #[doc(hidden)]
    fn allocate_counter(
        &mut self,
        type_id: u64,
        label: &str,
        stream: u64,
        participant: u64,
    ) -> Result<u64, ConductorError>;

    /// The client id the driver assigned to this connection.
    #[doc(hidden)]
    fn client_id(&self) -> u64;

    /// Releases what a late answer granted; whether it granted anything.
    #[doc(hidden)]
    fn release(&mut self, outcome: Outcome) -> bool;
}

impl sealed::Sealed for ClientConductor {}

impl Connection for ClientConductor {
    type Terms = karyos_sys::term_bytes::HeapTerms;

    fn add_network_publication(
        &mut self,
        uri: &str,
        stream_id: i32,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_network_publication(self, uri, stream_id, false)
    }

    fn add_network_concurrent_publication(
        &mut self,
        uri: &str,
        stream_id: i32,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_network_concurrent_publication(self, uri, stream_id, false)
    }

    fn add_network_subscription(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_network_subscription(self, uri, stream_id, role)
    }

    fn network_admission(
        &self,
        registration: u64,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        ClientConductor::network_admission(self, registration)
    }

    fn network_subscription_endpoint_failed(&self, registration: u64) -> bool {
        ClientConductor::network_subscription_endpoint_failed(self, registration)
    }

    fn add_network_publication_with_roles(
        &mut self,
        uri: &str,
        stream_id: i32,
        roles: &PublicationRoles,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_network_publication_with_roles(self, uri, stream_id, false, roles)
    }

    fn add_network_subscription_as(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
        identity: ReceiverIdentity,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_network_subscription_as(self, uri, stream_id, role, identity)
    }

    fn add_subscription(
        &mut self,
        stream: StreamKey,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_subscription(self, stream, role)
    }

    fn add_subscription_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_subscription_on_lane(self, stream, lane, role)
    }

    fn add_image_subscription(
        &mut self,
        stream: StreamKey,
        image: u64,
        parent: u64,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_image_subscription(self, stream, image, parent, lane, role)
    }

    fn add_publication_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
    ) -> Result<u64, ConductorError> {
        ClientConductor::add_publication_on_lane(self, stream, lane, false)
    }

    fn release_publication(&mut self, publication: ClientPublication<Self::Terms>) -> bool {
        // A handle that cannot be removed now is dropped, ending its lease.
        self.remove_publication(publication).is_ok()
    }

    fn release_concurrent_publication(
        &mut self,
        publication: ClientConcurrentPublication<Self::Terms>,
    ) -> bool {
        // A handle that cannot be removed now is dropped, ending its lease.
        self.remove_concurrent_publication(publication).is_ok()
    }

    fn release_subscription(
        &mut self,
        subscription: ClientSubscription<Self::Terms>,
    ) -> ReleaseOutcome<ClientSubscription<Self::Terms>> {
        ReleaseOutcome::of(self.remove_subscription(subscription))
    }

    fn remove_network_subscription(&mut self, registration: u64) -> Result<u64, ConductorError> {
        ClientConductor::remove_network_subscription(self, registration)
    }

    fn poll_into(&mut self, limit: usize, completions: &mut Vec<Completion>) -> ConductorPoll {
        self.poll(limit, |completion| completions.push(completion))
    }

    fn events_into(&mut self, events: &mut Vec<Event>) {
        events.extend(self.take_events());
    }

    fn events_dropped(&self) -> u64 {
        ClientConductor::events_dropped(self)
    }

    fn laps(&self) -> u64 {
        ClientConductor::laps(self)
    }

    fn publication(&self, outcome: Outcome) -> Result<ClientPublication<Self::Terms>, ClientError> {
        match outcome {
            Outcome::Publication(publication) => Ok(publication),
            other => Err(refusal(&other)),
        }
    }

    fn concurrent_publication(
        &self,
        outcome: Outcome,
    ) -> Result<ClientConcurrentPublication<Self::Terms>, ClientError> {
        match outcome {
            Outcome::ConcurrentPublication(publication) => Ok(publication),
            other => Err(refusal(&other)),
        }
    }

    fn subscription(
        &self,
        outcome: Outcome,
    ) -> Result<ClientSubscription<Self::Terms>, ClientError> {
        match outcome {
            Outcome::Subscription(subscription) => Ok(subscription),
            other => Err(refusal(&other)),
        }
    }

    fn add_conflated_subscription(&mut self, stream: StreamKey) -> Result<u64, ConductorError> {
        ClientConductor::add_conflated_subscription(self, stream)
    }

    fn allocate_counter(
        &mut self,
        type_id: u64,
        label: &str,
        stream: u64,
        participant: u64,
    ) -> Result<u64, ConductorError> {
        ClientConductor::allocate_counter(self, type_id, label, stream, participant)
    }

    fn client_id(&self) -> u64 {
        self.owner().client
    }

    fn conflated_subscription(
        &self,
        outcome: Outcome,
        _: ConflatedOptions,
    ) -> Result<ConflatedSubscription, ClientError> {
        Err(refusal(&outcome))
    }

    fn release(&mut self, outcome: Outcome) -> bool {
        match outcome {
            // Removed by the matching command; a handle that cannot be
            // removed now is dropped, which ends its lease.
            Outcome::Publication(publication) => self.remove_publication(publication).is_ok(),
            Outcome::ConcurrentPublication(publication) => {
                self.remove_concurrent_publication(publication).is_ok()
            }
            Outcome::Subscription(subscription) => self.remove_subscription(subscription).is_ok(),
            Outcome::NetworkSubscription { registration, .. } => {
                ClientConductor::remove_network_subscription(self, registration).is_ok()
            }
            _ => false,
        }
    }
}

#[cfg(target_os = "linux")]
impl sealed::Sealed for crate::ipc::RemoteClient {}

#[cfg(target_os = "linux")]
impl Connection for crate::ipc::RemoteClient {
    type Terms = karyos_sys::term_bytes::SharedTerms;

    fn drain_abandoned(&mut self) {
        crate::ipc::RemoteClient::drain_abandoned(self);
    }

    fn add_network_publication(
        &mut self,
        uri: &str,
        stream_id: i32,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_network_publication(self, uri, stream_id, false)
    }

    fn add_network_concurrent_publication(
        &mut self,
        uri: &str,
        stream_id: i32,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_network_concurrent_publication(self, uri, stream_id, false)
    }

    fn add_network_subscription(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_network_subscription(self, uri, stream_id, role)
    }

    fn network_admission(
        &self,
        registration: u64,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        crate::ipc::RemoteClient::network_admission(self, registration)
    }

    fn network_subscription_endpoint_failed(&self, registration: u64) -> bool {
        crate::ipc::RemoteClient::network_subscription_endpoint_failed(self, registration)
    }

    fn add_network_publication_with_roles(
        &mut self,
        uri: &str,
        stream_id: i32,
        roles: &PublicationRoles,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_network_publication_with_roles(
            self, uri, stream_id, false, roles,
        )
    }

    fn add_network_subscription_as(
        &mut self,
        uri: &str,
        stream_id: i32,
        role: SubscriberRole,
        identity: ReceiverIdentity,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_network_subscription_as(self, uri, stream_id, role, identity)
    }

    fn add_subscription(
        &mut self,
        stream: StreamKey,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_subscription(self, stream, role)
    }

    fn add_subscription_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_subscription_on_lane(self, stream, lane, role)
    }

    fn add_image_subscription(
        &mut self,
        stream: StreamKey,
        image: u64,
        parent: u64,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_image_subscription(self, stream, image, parent, lane, role)
    }

    fn add_publication_on_lane(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_publication_on_lane(self, stream, lane, false)
    }

    fn release_publication(&mut self, publication: ClientPublication<Self::Terms>) -> bool {
        // A handle that cannot be removed now is dropped: it detaches its
        // export, and its registration ends with the client.
        crate::ipc::RemoteClient::remove_publication(self, publication).is_ok()
    }

    fn release_concurrent_publication(
        &mut self,
        publication: ClientConcurrentPublication<Self::Terms>,
    ) -> bool {
        // As an exclusive handle: one that cannot be removed now is
        // dropped, and its registration ends with the client.
        crate::ipc::RemoteClient::remove_concurrent_publication(self, publication).is_ok()
    }

    fn release_subscription(
        &mut self,
        subscription: ClientSubscription<Self::Terms>,
    ) -> ReleaseOutcome<ClientSubscription<Self::Terms>> {
        ReleaseOutcome::of(crate::ipc::RemoteClient::remove_subscription(
            self,
            subscription,
        ))
    }

    fn remove_network_subscription(&mut self, registration: u64) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::remove_network_subscription(self, registration)
    }

    fn poll_into(&mut self, limit: usize, completions: &mut Vec<Completion>) -> ConductorPoll {
        self.poll(limit, |completion| completions.push(completion))
    }

    fn events_into(&mut self, events: &mut Vec<Event>) {
        events.extend(self.take_events());
    }

    fn events_dropped(&self) -> u64 {
        crate::ipc::RemoteClient::events_dropped(self)
    }

    fn laps(&self) -> u64 {
        crate::ipc::RemoteClient::laps(self)
    }

    fn publication(&self, outcome: Outcome) -> Result<ClientPublication<Self::Terms>, ClientError> {
        match outcome {
            Outcome::Fetchable(fetchable) => Ok(self.take_publication(&fetchable)?),
            other => Err(refusal(&other)),
        }
    }

    fn concurrent_publication(
        &self,
        outcome: Outcome,
    ) -> Result<ClientConcurrentPublication<Self::Terms>, ClientError> {
        match outcome {
            Outcome::Fetchable(fetchable) => Ok(self.take_concurrent_publication(&fetchable)?),
            other => Err(refusal(&other)),
        }
    }

    fn subscription(
        &self,
        outcome: Outcome,
    ) -> Result<ClientSubscription<Self::Terms>, ClientError> {
        match outcome {
            Outcome::Fetchable(fetchable) => Ok(self.take_subscription(&fetchable)?),
            other => Err(refusal(&other)),
        }
    }

    fn add_conflated_subscription(&mut self, stream: StreamKey) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::add_conflated_subscription(self, stream)
    }

    fn allocate_counter(
        &mut self,
        type_id: u64,
        label: &str,
        stream: u64,
        participant: u64,
    ) -> Result<u64, ConductorError> {
        crate::ipc::RemoteClient::allocate_counter(self, type_id, label, stream, participant)
    }

    fn client_id(&self) -> u64 {
        crate::ipc::RemoteClient::client(self)
    }

    fn conflated_subscription(
        &self,
        outcome: Outcome,
        options: ConflatedOptions,
    ) -> Result<ConflatedSubscription, ClientError> {
        match outcome {
            Outcome::FetchableConflated(fetchable) => {
                Ok(self.take_conflated(&fetchable, options.budget, options.limits)?)
            }
            other => Err(refusal(&other)),
        }
    }

    fn release(&mut self, outcome: Outcome) -> bool {
        match outcome {
            // Taken, then released: a publication is removed, as a
            // released one is; a subscription is dropped, which detaches
            // its export and ends its registration.
            Outcome::Fetchable(fetchable) => match fetchable.request {
                crate::conductor::Request::Publication { .. } => {
                    match self.take_publication(&fetchable) {
                        Ok(publication) => {
                            // Released either way: removed, or dropped
                            // until the client ends (`release_publication`).
                            let _ = self.release_publication(publication);
                            true
                        }
                        Err(error) => abandoned(&error) && self.remove_abandoned(&fetchable),
                    }
                }
                // Taken and dropped: it detaches its export, and its
                // registration ends with the client.
                crate::conductor::Request::ConcurrentPublication { .. } => {
                    match self.take_concurrent_publication(&fetchable) {
                        Ok(_) => true,
                        Err(error) => abandoned(&error) && self.remove_abandoned(&fetchable),
                    }
                }
                crate::conductor::Request::Subscription { .. } => {
                    match self.take_subscription(&fetchable) {
                        Ok(subscription) => {
                            // Released either way, as a publication is.
                            let _ = self.release_subscription(subscription);
                            true
                        }
                        Err(error) => abandoned(&error) && self.remove_abandoned(&fetchable),
                    }
                }
                _ => false,
            },
            Outcome::NetworkSubscription { registration, .. } => {
                crate::ipc::RemoteClient::remove_network_subscription(self, registration).is_ok()
            }
            // Taken and dropped: the view's drop unmaps the table and sends
            // the grant's `Detach`, which ends its export. A take that
            // fails, a table past the default limits included, detaches
            // the grant itself: either way it is released.
            Outcome::FetchableConflated(fetchable) => {
                let options = ConflatedOptions::default();
                let _ = self.take_conflated(&fetchable, options.budget, options.limits);
                true
            }
            _ => false,
        }
    }
}

/// Whether a late grant's take failed only because its fetch timed out: the
/// fetch is then abandoned, and its reply is drained at the next poll
/// (`Connection::drain_abandoned`), which detaches what it exported; the
/// caller removes its registration, so the grant is released all the same
/// (karyos#851).
#[cfg(target_os = "linux")]
fn abandoned(error: &crate::ipc::AttachError) -> bool {
    matches!(error, crate::ipc::AttachError::Timeout)
}

/// The error of an outcome that is not the grant asked for.
fn refusal(outcome: &Outcome) -> ClientError {
    match *outcome {
        Outcome::Refused {
            code: ErrorCode::UnsupportedChannel,
            detail,
        } => ClientError::UnsupportedChannel { detail },
        Outcome::Refused { code, detail } => ClientError::Refused { code, detail },
        _ => ClientError::Unknown,
    }
}

/// What a network subscription's images hand over from the client to the
/// subscription.
#[derive(Debug)]
struct Inbox<T: TermBytes> {
    /// Something is waiting: the subscription locks only then.
    changed: AtomicBool,
    state: Mutex<InboxState<T>>,
}

#[derive(Debug)]
struct InboxState<T: TermBytes> {
    /// Images attached and not yet taken, by attach id.
    arrived: Vec<Image<T>>,
    /// Attach ids of taken images retired since. With `arrived`, at most
    /// one entry per slot, so both stay within `max_images`.
    retired: Vec<u64>,
    /// Why the subscription is closed.
    closed: Option<ClientError>,
    /// Images refused: beyond the bound, or their attach failed.
    refused: u64,
    /// `ImageJoinLoss` events for this subscription not yet reported
    /// (ADR-0100), at most `max_images`, each tied to its attach: the
    /// attach id and session of the slot it was requested for.
    join_losses: Vec<PendingLoss>,
    /// Join losses that found the queue full, counted into the
    /// subscription's lost changes at its next adoption.
    join_losses_dropped: u64,
    /// The subscription was dropped: it took what had arrived, and an
    /// image attached since goes back to the client (karyos#1431).
    dropped: bool,
}

/// An attach's join loss waiting to be reported (ADR-0100): the attach it
/// belongs to, so the change names that image, after its arrival.
#[derive(Debug, Clone, Copy)]
struct PendingLoss {
    /// The attach id (the request sequence) of the image's slot.
    id: u64,
    session_id: i32,
    /// The image's registration.
    registration: u64,
    lane: karyos_sys::frame::Lane,
    loss: JoinLoss,
}

/// An attached image: its attach id (the request sequence), its session
/// and its subscription.
#[derive(Debug)]
struct Image<T: TermBytes> {
    id: u64,
    /// Its aggregate registration (ADR-0089).
    registration: u64,
    session_id: i32,
    /// Its lane, read when it was attached: its first, for an image read
    /// on every lane.
    lane: karyos_sys::frame::Lane,
    subscription: ImageReader<T>,
}

/// The lanes an image can have after its first.
const LATER_LANES: usize = 3;

const _: () = assert!(karyos_sys::frame::Lane::COUNT == 4);

/// The ends of the lanes after the first of a retired image read on every
/// lane, each with its lane, in lane order; all `None` when the
/// retirement is the one change that names lane 0
/// ([`ImageReader::later_ends`]).
type LaterEnds = [Option<(karyos_sys::frame::Lane, Option<ImageEnd>)>; LATER_LANES];

/// What reads an attached image: the subscription of its first lane, or
/// the aggregate subscription over every lane it has
/// ([`SubscriptionLanes::Every`]).
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "boxing the first-lane reader would add an indirection to every poll"
)]
enum ImageReader<T: TermBytes> {
    /// Lane 0 alone.
    First(ClientSubscription<T>),
    /// Every lane, served in DRR order.
    Every(Box<AggregateSubscription<T>>),
}

impl<T: TermBytes> ImageReader<T> {
    /// Moves to the successor mapping a holding poll stopped before, if it
    /// is offered.
    fn advance(&mut self) {
        match self {
            Self::First(subscription) => subscription.advance(),
            Self::Every(lanes) => lanes.advance(),
        }
    }

    /// The largest message it can deliver.
    fn max_message_length(&self) -> u32 {
        match self {
            Self::First(subscription) => subscription.max_message_length(),
            Self::Every(lanes) => lanes.max_message_length(),
        }
    }

    /// The image's end: the terminal seal of its first lane's mapping.
    fn terminal_seal(&self) -> Option<ImageEnd> {
        match self {
            Self::First(subscription) => subscription.terminal_seal(),
            Self::Every(lanes) => lanes.terminal_seal(),
        }
    }

    /// The ends of the lanes after the first, for a retirement reported
    /// lane by lane: each further lane with the terminal seal of its
    /// mapping, `None` for a lane that has none. All `None`, so that the
    /// retirement is the one change naming lane 0, for an image read on
    /// its first lane alone, for one whose every lane ended at a clean end
    /// of stream, and for one no lane of which is sealed (released while
    /// it was read). Reads the mappings; never allocates.
    fn later_ends(&self) -> LaterEnds {
        let none = [None; LATER_LANES];
        let Self::Every(lanes) = self else {
            return none;
        };
        let clean = |end: Option<ImageEnd>| {
            end.is_some_and(|end| {
                matches!(end.reason, karyos_sys::log_buffer::SealReason::EndOfStream)
            })
        };
        let first = lanes.terminal_seal();
        let mut sealed = first.is_some();
        let mut every_lane_clean = clean(first);
        let mut ends = none;
        for (slot, (lane, end)) in ends.iter_mut().zip(lanes.later_seals()) {
            sealed |= end.is_some();
            every_lane_clean &= clean(end);
            *slot = Some((lane, end));
        }
        if sealed && !every_lane_clean {
            ends
        } else {
            none
        }
    }

    /// Whether an end the image reports is sealed and still not
    /// positioned: its first lane's, and of an image read on every lane
    /// each further lane's too, since its retirement may carry them all.
    fn unpositioned(&self) -> bool {
        let waits = |end: Option<ImageEnd>| end.is_some_and(|end| end.position.is_none());
        match self {
            Self::First(subscription) => waits(subscription.terminal_seal()),
            Self::Every(lanes) => {
                waits(lanes.terminal_seal()) || lanes.later_seals().any(|(_, end)| waits(end))
            }
        }
    }

    /// Polls the image: with `hold`, without moving to a successor
    /// mapping. Returns the poll's summary and what it says of the stop
    /// the summary reports: for an image read on every lane, its lane.
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    fn poll<H>(
        &mut self,
        handler: &mut H,
        limit: MessageLimit,
        hold: bool,
    ) -> Result<(PollSummary, Reported), PollError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        match self {
            Self::First(subscription) => if hold {
                subscription.poll_holding(handler, limit)
            } else {
                subscription.poll(handler, limit)
            }
            .map(|summary| (summary, Reported::of_stream(&summary))),
            Self::Every(lanes) => Self::poll_lanes(
                lanes,
                |bytes, info| {
                    handler(bytes, info);
                    true
                },
                limit,
                hold,
            ),
        }
    }

    /// Polls the image with a handler that may decline a message, which
    /// then waits (on its lane, for an image read on every lane).
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    fn poll_taking<H>(
        &mut self,
        handler: H,
        limit: MessageLimit,
    ) -> Result<(PollSummary, Reported), PollError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        match self {
            Self::First(subscription) => subscription
                .poll_taking(handler, limit)
                .map(|summary| (summary, Reported::of_stream(&summary))),
            Self::Every(lanes) => Self::poll_lanes(lanes, handler, limit, false),
        }
    }

    /// One poll of every lane, as a subscription's poll reports it: the
    /// messages delivered over all the lanes, and what the first lane with
    /// more to report than deliveries reports, with that lane. A lane that
    /// failed fails the poll, after the deliveries of the others, and the
    /// error names it ([`PollError::lane`]); its summary counts those
    /// deliveries and reports nothing of another lane.
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    fn poll_lanes<H>(
        lanes: &mut AggregateSubscription<T>,
        mut handler: H,
        limit: MessageLimit,
        hold: bool,
    ) -> Result<(PollSummary, Reported), PollError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        let poll = lanes.poll_image(|bytes, _, info| handler(bytes, info), limit.get(), hold);
        let (lane, mut summary) = match poll.stopped {
            Some((lane, summary)) => (Some(lane), summary),
            None => (
                None,
                PollSummary {
                    delivered: poll.delivered,
                    ..PollSummary::default()
                },
            ),
        };
        summary.stopped_at_seal = poll.stopped_at_seal;
        match poll.failed {
            Some((failed, cause)) => Err(PollError::new(summary, cause).with_lane(failed)),
            None => Ok((
                summary,
                Reported {
                    lane,
                    again: poll.again,
                },
            )),
        }
    }

    /// The first lane's subscription, for the tests.
    #[cfg(test)]
    fn first(self) -> ClientSubscription<T> {
        match self {
            Self::First(subscription) => subscription,
            Self::Every(_) => panic!("an image read on every lane"),
        }
    }

    /// Hands each handle it holds to `release`, lane 0 first (control
    /// path: an every-lane reader's assemblies are freed).
    fn release_each(self, mut release: impl FnMut(ClientSubscription<T>)) {
        match self {
            Self::First(subscription) => release(subscription),
            Self::Every(lanes) => {
                for subscription in lanes.into_subscriptions() {
                    release(subscription);
                }
            }
        }
    }
}

/// Releases `subscription` through `connection`, keeping it in `pending`
/// to try again when its removal cannot be submitted now.
fn release_handle<C: Connection>(
    connection: &mut C,
    pending: &mut Vec<ClientSubscription<C::Terms>>,
    failed: &mut u64,
    subscription: ClientSubscription<C::Terms>,
) {
    match connection.release_subscription(subscription) {
        ReleaseOutcome::Submitted => {}
        ReleaseOutcome::Retry(subscription) => pending.push(subscription),
        ReleaseOutcome::Dropped => bump(failed),
    }
}

/// Releases every handle of an image's reader, as [`release_handle`].
fn release_image<C: Connection>(
    connection: &mut C,
    pending: &mut Vec<ClientSubscription<C::Terms>>,
    failed: &mut u64,
    image: ImageReader<C::Terms>,
) {
    image.release_each(|subscription| release_handle(connection, pending, failed, subscription));
}

/// Gives up the attach of the image `id` of `network`: the lanes already
/// attached are released, its slot is freed and it counts as refused. A
/// join loss one of those lanes reported goes with the slot, counted as a
/// lost change: no change of this image will carry it.
fn give_up<C: Connection>(
    connection: &mut C,
    pending: &mut Vec<ClientSubscription<C::Terms>>,
    failed: &mut u64,
    network: &mut Network<C::Terms>,
    inbox: &Inbox<C::Terms>,
    id: u64,
) {
    for (_, subscription) in network.take_building(id) {
        release_handle(connection, pending, failed, subscription);
    }
    network.slots.retain(|slot| slot.id != id);
    inbox.update(|state| {
        bump(&mut state.refused);
        state.forget_losses(id);
    });
}

impl<T: TermBytes> InboxState<T> {
    /// Forgets the join losses of the attach `id`, whose image will never
    /// be reported attached: no change will carry them, so they leave the
    /// bounded list, each counted as a lost change.
    fn forget_losses(&mut self, id: u64) {
        let before = self.join_losses.len();
        self.join_losses.retain(|pending| pending.id != id);
        let dropped = u64::try_from(before - self.join_losses.len()).unwrap_or(u64::MAX);
        self.join_losses_dropped = self.join_losses_dropped.saturating_add(dropped);
    }
}

impl<T: TermBytes> Inbox<T> {
    /// [`InboxState::forget_losses`] for an image whose slot went before
    /// it was handed over. The subscription is told only when a loss was
    /// dropped: it then counts it at its next adoption.
    fn forget_losses(&self, id: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = state.join_losses_dropped;
        state.forget_losses(id);
        if state.join_losses_dropped != before {
            self.changed.store(true, Ordering::Release);
        }
    }

    #[cfg(test)]
    fn new(max_images: usize) -> Self {
        Self::with_losses(max_images, max_images)
    }

    /// An inbox for `max_images` images that keeps at most `losses` join
    /// losses not yet reported: one per attach, so one per lane attached.
    fn with_losses(max_images: usize, losses: usize) -> Self {
        // A poll locks the state only once the client has changed it
        // under this lock, so the client is always first; the lock is
        // made here all the same (`crate::prelocked`), so that no order
        // of calls has to hold for a poll not to allocate.
        Self {
            changed: AtomicBool::new(false),
            state: crate::prelocked::mutex(InboxState {
                arrived: Vec::with_capacity(max_images),
                retired: Vec::with_capacity(max_images),
                closed: None,
                refused: 0,
                join_losses: Vec::with_capacity(losses),
                join_losses_dropped: 0,
                dropped: false,
            }),
        }
    }

    /// Hands an attached image to the subscription, or gives it back when
    /// the subscription was dropped since the client reached this inbox:
    /// the drop took what had arrived, and nobody would take this one or
    /// release it (karyos#1431).
    fn arrive(&self, image: Image<T>) -> Option<Image<T>> {
        let mut back = None;
        self.update(|state| {
            if state.dropped {
                back = Some(image);
            } else {
                state.arrived.push(image);
            }
        });
        back
    }

    /// Retires the image `id`: one not taken yet is returned, for the
    /// client to release; a taken one is released by its subscription.
    fn retire(&self, id: u64) -> Option<ImageReader<T>> {
        let mut removed = None;
        self.update(|state| {
            if let Some(index) = state.arrived.iter().position(|image| image.id == id) {
                removed = Some(state.arrived.swap_remove(index));
                // Never taken, so never reported attached: its loss goes
                // with it, counted as a lost change.
                state.forget_losses(id);
            } else {
                state.retired.push(id);
            }
        });
        removed.map(|image| image.subscription)
    }

    fn update(&self, change: impl FnOnce(&mut InboxState<T>)) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        change(&mut state);
        self.changed.store(true, Ordering::Release);
    }

    fn refused(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .refused
    }
}

/// A network subscription the client serves.
#[derive(Debug)]
struct Network<T: TermBytes> {
    registration: u64,
    inbox: Weak<Inbox<T>>,
    /// The image handles its subscription let go of, for the client to
    /// release; it outlives the subscription, so a dropped one's images
    /// are released too.
    released: Released<T>,
    /// The images holding a slot, attached or being attached: at most
    /// `max_images`. A refused image holds none.
    slots: Vec<Slot>,
    /// Closed (events were lost): its events are ignored.
    closed: bool,
    /// The subscription's role, which each image takes.
    role: SubscriberRole,
    /// The subscription's rejoin policy, a copy of which each image takes
    /// ([`RejoinPolicy::duplicate`]), and each lane of an image read on
    /// every lane.
    rejoin: RejoinPolicy,
    /// Which lanes of each image it attaches.
    reads: Reads,
    /// The images whose lanes are being attached, lane 0 first: each
    /// holds a slot, not attached yet. Empty unless it reads every lane.
    building: Vec<Building<T>>,
}

impl<T: TermBytes> Network<T> {
    /// Hands an attached image to its subscription through `inbox`. When
    /// the subscription was dropped after the client reached the inbox (on
    /// another thread), the image comes back: its slot is freed and its
    /// handle returned, for the client to release (karyos#1431).
    fn hand_over(&mut self, inbox: &Inbox<T>, image: Image<T>) -> Option<ImageReader<T>> {
        let image = inbox.arrive(image)?;
        self.slots.retain(|slot| slot.id != image.id);
        Some(image.subscription)
    }

    /// Takes the lanes attached so far of the image `id`, if its lanes
    /// are being attached: for whoever completes the image or gives it up.
    fn take_building(&mut self, id: u64) -> Vec<(karyos_sys::frame::Lane, ClientSubscription<T>)> {
        match self.building.iter().position(|building| building.id == id) {
            Some(at) => self.building.swap_remove(at).lanes,
            None => Vec::new(),
        }
    }
}

/// Which lanes of its images a network subscription attaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Lane 0 alone.
    First,
    /// Every lane: as many as the URI names, or, when it names none, as
    /// the image has.
    Every {
        /// The lane count the subscription's URI names.
        named: Option<u8>,
    },
}

impl Reads {
    /// The lanes of an image that each report for themselves: one, or
    /// every lane a stream can have.
    fn lanes_per_image(self) -> usize {
        match self {
            Self::First => 1,
            Self::Every { .. } => usize::from(karyos_sys::frame::Lane::COUNT),
        }
    }

    /// The image changes a subscription of `max_images` images queues:
    /// `CHANGES_PER_IMAGE` for each lane that reports, since a retirement
    /// may be reported lane by lane. `None` beyond `usize`.
    fn max_changes(self, max_images: usize) -> Option<usize> {
        CHANGES_PER_IMAGE
            .checked_mul(self.lanes_per_image())?
            .checked_mul(max_images)
    }

    /// The join losses its inbox keeps: each attach may report one, so
    /// one per image, or one per lane of an image read on every lane.
    fn join_losses(self, max_images: usize) -> usize {
        max_images.saturating_mul(self.lanes_per_image())
    }
}

/// An image of a subscription of every lane whose lanes are being
/// attached, each asked for after the one before was granted.
#[derive(Debug)]
struct Building<T: TermBytes> {
    /// The image's id: the sequence of its first lane's attach.
    id: u64,
    /// The lanes attached so far, in lane order.
    lanes: Vec<(karyos_sys::frame::Lane, ClientSubscription<T>)>,
    /// The driver refused the lane after these as past the image's last,
    /// with a URI that names no count: every lane it has is attached,
    /// unless the image retired and was refused alike. It is handed over
    /// after the events of the service that took the refusal
    /// ([`Client::hand_over_complete`]), which hold that retirement if
    /// there was one.
    complete: bool,
}

/// An image holding a slot of its network subscription.
#[derive(Debug, Clone, Copy)]
struct Slot {
    /// The attach request's sequence: the image's id.
    id: u64,
    /// The image's aggregate registration, which names it in the driver's
    /// events (per-source-images.md, D2-5).
    image: u64,
    session_id: i32,
    /// Its grant arrived and was handed to the subscription.
    attached: bool,
}

/// An image attach in flight.
#[derive(Debug, Clone, Copy)]
struct Attach {
    sequence: u64,
    registration: u64,
    /// Its image retired first: the grant is released.
    cancelled: bool,
    /// The id of the image's slot: the sequence of its first lane's
    /// attach, so this attach's own for lane 0.
    image: u64,
    /// The lane asked for.
    lane: karyos_sys::frame::Lane,
    /// The image's alias, which the attach of its next lane names again.
    stream: StreamKey,
}

/// The image handles a network subscription let go of, which the
/// client releases at its next service. Reserved for [`bin_reserve`], an
/// upper bound on what can come between two services, so a push never
/// reallocates (karyos#1431).
type Released<T> = Arc<Mutex<Vec<ImageReader<T>>>>;

/// The bin of a network subscription that may attach `max_images` images,
/// reserved for [`bin_reserve`]. Its lock is made here
/// (`crate::prelocked`): the poll that adopts the subscription's first
/// change may be the first to lock it.
fn image_bin<T: TermBytes>(max_images: usize) -> Released<T> {
    Arc::new(crate::prelocked::mutex(Vec::with_capacity(bin_reserve(
        max_images,
    ))))
}

/// The image changes a network subscription queues per image it may
/// attach, `max_changes` being this times `max_images`: one adoption's
/// retirements, arrivals and a close's drain. As many may wait behind the
/// queue, in its hold (karyos#1419).
const CHANGES_PER_IMAGE: usize = 3;

/// The handles a network subscription's bin of released ones is reserved
/// for per image it may attach ([`bin_reserve`]): the hold's
/// `CHANGES_PER_IMAGE`, then one for the images taken and one for the
/// slots not taken yet.
const RELEASES_PER_IMAGE: usize = CHANGES_PER_IMAGE + 2;

/// The room a network subscription's bin of released handles is reserved
/// for: `RELEASES_PER_IMAGE * max_images`, `5 * max_images`, an upper bound
/// on the handles that can come between two services, by the three sets
/// below, not a count any sequence reaches (karyos#1431). Every service of
/// the client ends by draining the bin, and until the next one ends a
/// handle can come only from an image that was, at that drain:
///
/// - a retirement that waits in the subscription's hold, which holds
///   `max_changes`, `CHANGES_PER_IMAGE * max_images`, at most
///   (karyos#1419);
/// - taken by the subscription, `max_images` at most;
/// - holding a slot but not taken yet (arrived, or its attach pending): a
///   slot each, so `max_images` less the taken images that still hold one.
///
/// An attach requested in a service completes in a later one, after that
/// service's drain, and each handle goes to the bin once. A retirement
/// holds no slot (it frees it when announced), which is why the taken
/// images and the slots are counted apart. The bound is not tight: since
/// each image's arrival comes before its retirement in the hold, fewer
/// retirements than `max_changes` wait there at once.
fn bin_reserve(max_images: usize) -> usize {
    // The context's build checked it.
    max_images.saturating_mul(RELEASES_PER_IMAGE)
}

/// What a waited request found.
enum Found<T: TermBytes> {
    Outcome(Box<Outcome>),
    Network(u64, Option<SocketAddr>, Arc<Inbox<T>>, Released<T>),
}

/// The application's client (SPEC §10): see the module docs.
#[derive(Debug)]
pub struct Client<C: Connection> {
    connection: C,
    context: Context,
    networks: Vec<Network<C::Terms>>,
    attaches: Vec<Attach>,
    /// Network subscriptions dropped whose removal is not submitted yet.
    removals: Vec<u64>,
    events_dropped: u64,
    /// The connection's broadcast laps seen so far.
    laps: u64,
    /// Late grants released after their request timed out.
    late_released: u64,
    /// Publication handles released whose removal could not be sent.
    releases_failed: u64,
    /// Subscription handles released whose removal could not be sent.
    subscription_releases_failed: u64,
    /// The releases not submitted yet, tried again at each service
    /// (karyos#1067).
    pending_releases: Vec<ClientSubscription<C::Terms>>,
    completions: Vec<Completion>,
    events: Vec<Event>,
    /// The role and rejoin policy of the network subscription being added,
    /// which its record takes when its grant arrives, before the events
    /// that announce its first images.
    adding: Option<(SubscriberRole, RejoinPolicy, Reads)>,
    /// The application counters registered, by label and kind, each alive
    /// while its handle is (R-CORE-3); at most `max_counters_per_client`
    /// once the dead are pruned.
    applications: Vec<(String, CounterKind, Weak<()>)>,
    /// The trace points registered, by label, each alive while its handle
    /// is (R-CORE-1).
    points: Vec<(String, Weak<()>)>,
    /// The replay-target subscribers made by [`Client::replay_targets`].
    targets: Vec<Arc<Mutex<targets::Target<C::Terms>>>>,
    /// Their requests in flight.
    target_asks: Vec<targets::TargetAsk<C::Terms>>,
    /// The bins of the every-lane readers and of the subscriptions of one
    /// lane made here, each alive while its reader is: what their polls
    /// left, which a poll must not free, is dropped at each service
    /// ([`Client::remove_dropped`]).
    bins: Vec<crate::aggregate::WeakLeftovers<C::Terms>>,
    /// Where a bin is emptied to, kept for its capacity: a whole bin's.
    emptied: Vec<Leftover<C::Terms>>,
}

#[cfg(target_os = "linux")]
impl Client<crate::ipc::RemoteClient> {
    /// Attaches to the driver whose admission socket is in the context's
    /// directory, waiting at most the context's attach timeout per message
    /// of the attach, then its timeout per message of every later fetch.
    ///
    /// # Errors
    ///
    /// [`ClientError::NoDirectory`], `ClientError::Attach`.
    pub fn connect(context: Context) -> Result<Self, ClientError> {
        let dir = context.dir.as_deref().ok_or(ClientError::NoDirectory)?;
        let remote = crate::ipc::attach_with(
            dir,
            context.attach_timeout,
            context.timeout,
            context.max_pending,
        )?;
        Ok(Self::new(remote, context))
    }
}

impl Client<ClientConductor> {
    /// A client over an in-process conductor of an embedded driver, which
    /// the application drives on another thread (see the module docs).
    #[must_use]
    pub fn with_conductor(conductor: ClientConductor, context: Context) -> Self {
        Self::new(conductor, context)
    }
}

impl<C: Connection> Client<C> {
    fn new(connection: C, context: Context) -> Self {
        let events_dropped = connection.events_dropped();
        let laps = connection.laps();
        // Every attach is a request in flight: at most max_pending.
        let attaches = Vec::with_capacity(context.max_pending);
        Self {
            connection,
            context,
            networks: Vec::new(),
            attaches,
            removals: Vec::new(),
            events_dropped,
            laps,
            late_released: 0,
            releases_failed: 0,
            subscription_releases_failed: 0,
            pending_releases: Vec::with_capacity(RELEASE_RETRIES),
            completions: Vec::new(),
            events: Vec::new(),
            adding: None,
            applications: Vec::new(),
            points: Vec::new(),
            targets: Vec::new(),
            target_asks: Vec::new(),
            bins: Vec::new(),
            emptied: Vec::with_capacity(
                crate::aggregate::LEFT_PER_LANE
                    .saturating_mul(usize::from(karyos_sys::frame::Lane::COUNT)),
            ),
        }
    }

    /// Grants that arrived after their request timed out, released at
    /// once (the handle dropped, or the network subscription removed).
    #[must_use]
    pub fn late_grants_released(&self) -> u64 {
        self.late_released
    }

    /// Publication handles released ([`Client::remove_publication`], or a
    /// lane given back when a publication was refused) whose removal could
    /// not be sent: the handle was dropped instead, so the driver keeps the
    /// publication until its lease ends (in process) or the client ends
    /// (remote), with no EOS. Sticky at `u64::MAX`.
    #[must_use]
    pub fn publication_releases_failed(&self) -> u64 {
        self.releases_failed
    }

    /// Subscription handles released ([`Client::remove_subscription`], or
    /// an image's handle let go of) whose removal could not be sent: the
    /// handle was dropped instead. In process its lease ends; for a remote
    /// client its export is detached, and the driver reclaims the
    /// registration once its last grant ends. Sticky at `u64::MAX`.
    #[must_use]
    pub fn subscription_releases_failed(&self) -> u64 {
        self.subscription_releases_failed
    }

    /// The exclusive publication of `stream_id` on the channel `uri`: a
    /// `karyos:ipc` URI names the only stream of the id, a `karyos:udp`
    /// one creates a network publication. Offers are refused while no
    /// subscriber is connected.
    ///
    /// It holds every lane, all or nothing. A URI that names `lanes` takes
    /// exactly that many: the driver refuses a count other than the
    /// stream's with `LaneMismatch` before granting anything, so the
    /// publication can be asked for again. A lane refused or timed out
    /// after lane 0 releases the lanes granted, but the stream's exclusive
    /// publication is granted once per incarnation: it cannot be taken
    /// again until the stream is configured anew.
    /// A URI that names none takes the lanes the stream configures, which
    /// the facade does not know (a driver's default, an IPC aggregate's
    /// configuration): lanes are taken until the driver refuses one with
    /// `UnknownStream`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Conductor`] for a URI that does not parse or a
    /// request that cannot be submitted, [`ClientError::Timeout`],
    /// [`ClientError::UnsupportedChannel`], [`ClientError::Refused`],
    /// [`ClientError::Unknown`], and on Linux `ClientError::Attach`.
    pub fn add_exclusive_publication(
        &mut self,
        uri: &str,
        stream_id: StreamId,
    ) -> Result<Publication<C::Terms>, ClientError> {
        self.exclusive_publication(uri, stream_id, None)
    }

    /// [`Client::add_exclusive_publication`] of a `karyos:udp` channel
    /// whose receivers have the configured `roles` (owner decisions of
    /// 2026-10-21, item 7; karyos#637): the required `receiver_id`s and
    /// the receivers' tags. The channel's `fc` is the one source of the
    /// strategy, and `roles.strategy` must name it (`min` without one):
    /// otherwise the driver refuses with `StrategyConflict`. A `karyos:ipc`
    /// URI is refused with `UnsupportedChannel`.
    ///
    /// The request carries no guard of the driver, so the publication is not
    /// bound to one: the host of the driver adds a publication that has a
    /// `NetworkGuard`.
    ///
    /// # Errors
    ///
    /// As [`Client::add_exclusive_publication`]; roles the command ring's
    /// largest record cannot carry are refused before anything is
    /// requested (`ConductorError::CommandTooLarge`).
    pub fn add_exclusive_publication_with_roles(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        roles: &PublicationRoles,
    ) -> Result<Publication<C::Terms>, ClientError> {
        self.exclusive_publication(uri, stream_id, Some(roles))
    }

    fn exclusive_publication(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        roles: Option<&PublicationRoles>,
    ) -> Result<Publication<C::Terms>, ClientError> {
        let sequence = match roles {
            Some(roles) => {
                self.connection
                    .add_network_publication_with_roles(uri, stream_id.get(), roles)?
            }
            None => self
                .connection
                .add_network_publication(uri, stream_id.get())?,
        };
        let first = match self.wait(sequence)? {
            Found::Outcome(outcome) => self.connection.publication(*outcome)?,
            Found::Network(..) => return Err(ClientError::Unknown),
        };
        // The URI's lane count when it names one; it parsed when the
        // request was submitted.
        let named = karyos_protocol::channel::ChannelConfig::parse(uri)
            .ok()
            .and_then(|channel| channel.common.lanes);
        let count = named.unwrap_or(karyos_sys::frame::Lane::COUNT);
        let stream = first.stream();
        let mut lanes = vec![first];
        for index in 1..count {
            let refused = match karyos_sys::frame::Lane::try_new(index) {
                Ok(lane) => match self.lane_grant(stream, lane) {
                    Ok(Some(publication)) => {
                        lanes.push(publication);
                        continue;
                    }
                    // The stream configures no more lanes: the end of an
                    // unnamed count, a refusal of a named one.
                    Ok(None) if named.is_none() => break,
                    // The driver checks a named count against the stream
                    // before lane 0 (LaneMismatch); this is a stream that
                    // changed meanwhile. The detail is the stream id, as
                    // the driver's.
                    Ok(None) => ClientError::Refused {
                        code: ErrorCode::UnknownStream,
                        detail: u64::from(stream.stream_id.cast_unsigned()),
                    },
                    Err(error) => error,
                },
                Err(_) => ClientError::Unknown,
            };
            for publication in lanes {
                if !self.connection.release_publication(publication) {
                    bump(&mut self.releases_failed);
                }
            }
            return Err(refused);
        }
        Ok(Publication::new(lanes))
    }

    /// The admission state of `publication`, a network publication of
    /// this client, as its sender last observed it (owner item 7,
    /// karyos#637): `Open`; `NotJoined` while a configured required
    /// receiver has not joined; `LostRequired` once one is lost;
    /// `EndpointFailed` when every path's endpoint failed for good
    /// (karyos#1571): remove and add the publication again to recover.
    /// `None` until the driver reports it, for a publication that is not a
    /// network one, and after this client lapped the driver's broadcast
    /// until the state is sent again. It is the last state observed, not a
    /// list of transitions. Offers keep the existing outcome mapping:
    /// under `NotJoined`, `LostRequired` and `EndpointFailed` the sender
    /// stages nothing, so the publication fills its window and offers answer
    /// `OfferError::BackPressured`, never a terminal outcome.
    #[must_use]
    pub fn network_admission(
        &self,
        publication: &Publication<C::Terms>,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        self.network_admission_of(publication.registration()?)
    }

    /// As [`Client::network_admission`], of the publication whose grant is
    /// `registration` ([`Publication::registration`]).
    #[must_use]
    pub fn network_admission_of(
        &self,
        registration: u64,
    ) -> Option<karyos_protocol::cnc::NetworkAdmission> {
        self.connection.network_admission(registration)
    }

    /// Whether the driver reported that the network subscription whose grant
    /// is `registration` has failed for good (karyos#1571): `true` once the
    /// driver broadcasts `SubscriptionEndpointFailed` and the client polled
    /// it. It stays `true` except after a lap until the driver answers again
    /// (a lap also closes the subscription with `EventsLost`), or with a
    /// driver that predates ABI 0.1.11.
    #[must_use]
    pub fn network_subscription_endpoint_failed_of(&self, registration: u64) -> bool {
        self.connection
            .network_subscription_endpoint_failed(registration)
    }

    /// A concurrent publication of `stream_id` on the `karyos:ipc` channel
    /// `uri`: a handle on lane 0 of the only stream of the id, shared with
    /// its other publishers (SPEC §4, concurrent publication; M11). The
    /// handle always operates on lane 0, even when the stream configures
    /// more than one lane.
    ///
    /// A URI that names `lanes` names the stream's configured lane count
    /// independently of the lane 0 handle: the driver refuses a count other
    /// than the stream's with `LaneMismatch` (its detail the configured
    /// lane count) before acquiring a publisher slot or consuming a
    /// registration. Omitting `lanes` accepts the stream's configured
    /// cardinality.
    ///
    /// The stream must be configured concurrent: the driver refuses an
    /// exclusive stream or an in-process command-ring request on a guarded
    /// stream with `InvalidPublicationMode` (even when `lanes` is named),
    /// an unknown stream with `UnknownStream`, and a `karyos:udp`
    /// channel with `UnsupportedChannel`, as a network publication is
    /// exclusive. Offers are refused while no subscriber is connected.
    ///
    /// # Errors
    ///
    /// As [`Client::add_exclusive_publication`].
    pub fn add_concurrent_publication(
        &mut self,
        uri: &str,
        stream_id: StreamId,
    ) -> Result<ClientConcurrentPublication<C::Terms>, ClientError> {
        let sequence = self
            .connection
            .add_network_concurrent_publication(uri, stream_id.get())?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => self.connection.concurrent_publication(*outcome),
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// A concurrent publisher of `stream_id` on the `karyos:ipc` channel
    /// `uri` (SPEC §4, §10; karyos#1480): one writer on lane 0 of the
    /// stream, with its own registration. It is
    /// [`Client::add_concurrent_publication`] with the supported
    /// [`ConcurrentPublisher`] as its result, by the same request to the
    /// driver and with the same refusals: `InvalidPublicationMode` for an
    /// exclusive stream, `LaneMismatch`, with the configured count as its
    /// detail, for a URI that names another lane count than the stream's,
    /// `PublicationTaken` once every writer slot is held, and
    /// `UnsupportedChannel` for a `karyos:udp` channel. Offers are refused
    /// while no subscriber is connected, unless the stream allows
    /// unconnected offers.
    ///
    /// A guarded stream has refusals of its own (ADR-0092). A client of a
    /// driver in its own process always gets `InvalidPublicationMode`. For
    /// the clients of a driver in another process, while the guard is open
    /// all the writers of one incarnation belong to the client that took the
    /// first, and another client gets `InvalidPublicationMode`.
    /// `GuardHandlesExhausted`, with the stream's handle count as its
    /// detail, means the incarnation has issued every handle slot; removing
    /// a publisher gives none back. Once the guard has closed, and until it
    /// reopens, a registration is refused with `ResourcesUnavailable`, with
    /// the stream id as its detail, whichever of them asks.
    ///
    /// # Errors
    ///
    /// As [`Client::add_concurrent_publication`].
    pub fn add_concurrent_publisher(
        &mut self,
        uri: &str,
        stream_id: StreamId,
    ) -> Result<ConcurrentPublisher<C::Terms>, ClientError> {
        self.add_concurrent_publication(uri, stream_id)
            .map(ConcurrentPublisher::new)
    }

    /// The subscription of every lane of the `karyos:ipc` stream whose
    /// lane 0 is `first` (karyos#1433): lanes 1 and above are attached
    /// one after another until the stream configures no more. A count the
    /// URI named must be the stream's: the driver checks it for a
    /// publication alone, so it is checked here, with the driver's code
    /// and detail (`LaneMismatch`, the lanes the stream configures). All
    /// or nothing: when a lane or the count is refused, the lanes already
    /// granted are released. Each lane takes a copy of `rejoin`.
    fn every_lane(
        &mut self,
        first: ClientSubscription<C::Terms>,
        role: SubscriberRole,
        rejoin: Option<&RejoinPolicy>,
        named: Option<u8>,
    ) -> Result<Subscription<C::Terms>, ClientError> {
        let with_policy = |subscription: ClientSubscription<C::Terms>| match rejoin
            .and_then(RejoinPolicy::duplicate)
        {
            Some(policy) => subscription.with_rejoin(policy),
            None => subscription,
        };
        let stream = first.stream_key();
        let count = karyos_sys::frame::Lane::COUNT;
        let mut lanes = Vec::with_capacity(usize::from(count));
        lanes.push((karyos_sys::frame::Lane::ZERO, with_policy(first)));
        let mut refused = stream.is_none().then_some(ClientError::Unknown);
        for index in 1..count {
            let Some(stream) = stream else {
                break;
            };
            let granted = match karyos_sys::frame::Lane::try_new(index) {
                Ok(lane) => self
                    .lane_subscription(stream, lane, role)
                    .map(|granted| granted.map(|subscription| (lane, subscription))),
                Err(_) => Err(ClientError::Unknown),
            };
            match granted {
                Ok(Some((lane, subscription))) => lanes.push((lane, with_policy(subscription))),
                // The stream configures no more lanes.
                Ok(None) => break,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
        }
        if refused.is_none()
            && let Some(named) = named
            && usize::from(named) != lanes.len()
        {
            refused = Some(ClientError::Refused {
                code: ErrorCode::LaneMismatch,
                detail: u64::try_from(lanes.len()).unwrap_or(u64::MAX),
            });
        }
        // The lanes are served as an image's are: each with a quantum of
        // four of its largest frames.
        let profile = match refused {
            None => crate::aggregate::image_profile(&lanes).ok_or(ClientError::Unknown),
            Some(error) => Err(error),
        };
        let reader = match profile {
            Ok(profile) => AggregateSubscription::of_stream(profile, lanes),
            Err(error) => Err(crate::aggregate::Refused { error, lanes }),
        };
        match reader {
            Ok(reader) => {
                if let Some(bin) = reader.leftovers() {
                    self.bins.push(Arc::downgrade(bin));
                }
                Ok(Subscription {
                    kind: Kind::Lanes(Box::new(Lanes::new(reader))),
                })
            }
            // Whatever refused it, a lane, the count or the reader, the
            // lanes granted are released: none is dropped unsaid.
            Err(refused) => {
                for (_, subscription) in refused.lanes {
                    release_handle(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        subscription,
                    );
                }
                Err(refused.error)
            }
        }
    }

    /// The subscription of `lane` of the `karyos:ipc` stream `stream`;
    /// `None` when the stream does not configure the lane.
    fn lane_subscription(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
        role: SubscriberRole,
    ) -> Result<Option<ClientSubscription<C::Terms>>, ClientError> {
        let sequence = self
            .connection
            .add_subscription_on_lane(stream, lane, role)?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => match *outcome {
                Outcome::Refused {
                    code: ErrorCode::UnknownStream,
                    ..
                } => Ok(None),
                other => self.connection.subscription(other).map(Some),
            },
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// The exclusive publication of `lane` of `stream`; `None` when the
    /// stream does not configure the lane.
    fn lane_grant(
        &mut self,
        stream: StreamKey,
        lane: karyos_sys::frame::Lane,
    ) -> Result<Option<ClientPublication<C::Terms>>, ClientError> {
        let sequence = self.connection.add_publication_on_lane(stream, lane)?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => match *outcome {
                Outcome::Refused {
                    code: ErrorCode::UnknownStream,
                    ..
                } => Ok(None),
                other => self.connection.publication(other).map(Some),
            },
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// Releases `publication`'s handles, as dropping it does not remove
    /// them from the driver at once.
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use karyos_client::{Client, Context, StreamId};
    ///
    /// let mut client = Client::connect(Context::builder().dir("/dev/shm/karyos").build()?)?;
    /// let orders = client.add_exclusive_publication("karyos:ipc", StreamId::new(1001))?;
    /// client.remove_publication(orders);
    /// # Ok(())
    /// # }
    /// # #[cfg(not(target_os = "linux"))]
    /// # fn main() {}
    /// ```
    pub fn remove_publication(&mut self, publication: Publication<C::Terms>) {
        for lane in publication.into_lanes() {
            if !self.connection.release_publication(lane) {
                bump(&mut self.releases_failed);
            }
        }
    }

    /// Removes a concurrent handle this client took
    /// ([`Client::add_concurrent_publication`]), as
    /// [`Client::remove_publication`] does an exclusive publication: the
    /// driver frees its publisher slot, so the stream's `publishers` bound
    /// counts it no more. A removal that cannot be sent drops the handle
    /// instead and is counted ([`Client::publication_releases_failed`]):
    /// in process its lease ends; for a remote client the slot is held
    /// until the client ends.
    pub fn remove_concurrent_publication(
        &mut self,
        publication: ClientConcurrentPublication<C::Terms>,
    ) {
        if !self.connection.release_concurrent_publication(publication) {
            bump(&mut self.releases_failed);
        }
    }

    /// Removes a concurrent publisher this client granted
    /// ([`Client::add_concurrent_publisher`]), as
    /// [`Client::remove_concurrent_publication`] does a handle. A removal
    /// that could not be submitted is counted by
    /// [`Client::publication_releases_failed`]; the count says nothing of
    /// what the driver did with a submitted one, nor of a later detach.
    pub fn remove_concurrent_publisher(&mut self, publisher: ConcurrentPublisher<C::Terms>) {
        self.remove_concurrent_publication(publisher.into_inner());
    }

    /// Removes a subscription this client handed out, as
    /// [`Client::remove_publication`] does a publication: a `karyos:ipc`
    /// one is removed at the driver; a `karyos:udp` one releases every
    /// image it reads, and its network subscription is removed. A removal
    /// that cannot be sent drops the handle instead and is counted
    /// ([`Client::subscription_releases_failed`]). Dropping a subscription
    /// without this ends it too: in process its lease ends, and for a
    /// remote client the driver reclaims its registration once its grant
    /// is detached.
    pub fn remove_subscription(&mut self, subscription: Subscription<C::Terms>) {
        match subscription.kind {
            Kind::Stream(subscription) => {
                self.release(*subscription);
            }
            Kind::Lanes(lanes) => {
                for subscription in lanes.lanes.into_subscriptions() {
                    release_handle(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        subscription,
                    );
                }
            }
            // Its images go to the client's release bin as it drops.
            Kind::Images(images) => drop(images),
        }
        self.remove_dropped();
    }

    /// A subscription of `stream_id` on the channel `uri`: a `karyos:ipc`
    /// URI reads the only stream of the id, a `karyos:udp` one the images
    /// of a network subscription (see the module docs). A required reader
    /// that rejoins at the head ([`SubscriptionOptions::default`]).
    ///
    /// # Errors
    ///
    /// As [`Client::add_exclusive_publication`].
    pub fn add_subscription(
        &mut self,
        uri: &str,
        stream_id: StreamId,
    ) -> Result<Subscription<C::Terms>, ClientError> {
        self.add_subscription_with(uri, stream_id, SubscriptionOptions::default())
    }

    /// As [`Client::add_subscription`], with the reader's role and rejoin
    /// policy (`quantstratum-docs: karyos/design/rejoin-policies.md`). Each
    /// image of a network subscription takes the role and a copy of the
    /// policy; a snapshot policy serves one stream, so a network
    /// subscription refuses it.
    ///
    /// # Errors
    ///
    /// As [`Client::add_exclusive_publication`];
    /// [`ClientError::InvalidOptions`] for a snapshot policy (or a replay
    /// whose secondary is one) on a `karyos:udp` URI, before anything is
    /// requested.
    pub fn add_subscription_with(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        options: SubscriptionOptions,
    ) -> Result<Subscription<C::Terms>, ClientError> {
        self.subscription(uri, stream_id, options, None)
    }

    /// [`Client::add_subscription_with`] of a `karyos:udp` channel whose
    /// images name the configured receiver `identity` (MC-1, MC-2; owner
    /// item 7, karyos#637): its `receiver_id` in every RB block and its
    /// `group_tag` in their SMs, what a publication's required
    /// `receiver_id`s and `tagged` group name. A `karyos:ipc` URI is
    /// refused with `UnsupportedChannel`; another identity on the same
    /// endpoint and stream with `ReceiverIdentityMismatch`.
    ///
    /// # Errors
    ///
    /// As [`Client::add_subscription_with`].
    pub fn add_subscription_as(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        options: SubscriptionOptions,
        identity: ReceiverIdentity,
    ) -> Result<Subscription<C::Terms>, ClientError> {
        self.subscription(uri, stream_id, options, Some(identity))
    }

    fn subscription(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        options: SubscriptionOptions,
        identity: Option<ReceiverIdentity>,
    ) -> Result<Subscription<C::Terms>, ClientError> {
        let SubscriptionOptions {
            role,
            rejoin,
            lanes,
        } = options;
        let network = uri.starts_with("karyos:udp");
        let reads = match lanes {
            SubscriptionLanes::First => Reads::First,
            // The URI's lane count when it names one; a URI that does not
            // parse is refused by the driver below.
            SubscriptionLanes::Every => Reads::Every {
                named: karyos_protocol::channel::ChannelConfig::parse(uri)
                    .ok()
                    .and_then(|channel| channel.common.lanes),
            },
        };
        if network && rejoin.duplicate().is_none() {
            return Err(ClientError::InvalidOptions {
                reason: "a snapshot rejoin serves one stream, not a network subscription's images",
            });
        }
        if reads != Reads::First && rejoin.duplicate().is_none() {
            return Err(ClientError::InvalidOptions {
                reason: "a snapshot rejoin serves one lane, not every lane of a stream",
            });
        }
        // The context's build checked it for a subscription of the first
        // lane; one of every lane may report a retirement lane by lane,
        // and queues that many more changes per image.
        let max_changes =
            reads
                .max_changes(self.context.max_images)
                .ok_or(ClientError::InvalidContext {
                    reason: "too many images to queue their changes",
                })?;
        let sequence = match identity {
            Some(identity) => {
                self.connection
                    .add_network_subscription_as(uri, stream_id.get(), role, identity)?
            }
            None => self
                .connection
                .add_network_subscription(uri, stream_id.get(), role)?,
        };
        // A network grant's record takes the role and policy when the grant
        // arrives (`found`), before the events announcing its images; a
        // stream subscription takes the policy back here.
        self.adding = Some((role, rejoin, reads));
        let found = self.wait(sequence);
        let unclaimed = self.adding.take();
        match found? {
            Found::Outcome(outcome) => {
                let subscription = self.connection.subscription(*outcome)?;
                let rejoin = unclaimed.map(|(_, rejoin, _)| rejoin);
                if let Reads::Every { named } = reads {
                    return self.every_lane(subscription, role, rejoin.as_ref(), named);
                }
                let subscription = match rejoin {
                    Some(rejoin) => subscription.with_rejoin(rejoin),
                    None => subscription,
                };
                // What a close by its rejoin policy leaves, which its
                // poll must not drop, waits in its generation link for
                // whoever serves the link (karyos#1456): the driver, for
                // a handle in its process; this client's connection, at
                // each service, for a remote one. An image's reader of
                // one lane is such a handle too.
                Ok(Subscription {
                    kind: Kind::Stream(Box::new(subscription)),
                })
            }
            Found::Network(registration, bound, inbox, released) => Ok(Subscription {
                kind: Kind::Images(Images {
                    registration,
                    bound,
                    inbox,
                    released,
                    images: Vec::with_capacity(self.context.max_images),
                    next: 0,
                    closed: None,
                    changes: std::collections::VecDeque::with_capacity(max_changes),
                    max_changes,
                    changes_lost: 0,
                    held: std::collections::VecDeque::with_capacity(max_changes),
                }),
            }),
        }
    }

    /// A view of the conflation table of the `karyos:ipc` stream
    /// `stream_id`, with the default [`ConflatedOptions`]: each poll hands
    /// over the latest value of the keys changed since the last one
    /// (SPEC.md §7.1, §10; `quantstratum-docs:
    /// karyos/design/conflation-end-to-end.md`, Cross-process views).
    ///
    /// A client attached to a driver in another process takes it; a
    /// client of a driver in this process is refused by its driver, which
    /// gives in-process views itself (`EmbeddedDriver::subscribe_conflated`).
    ///
    /// A `karyos:udp` channel's conflated view, a network image's, is not
    /// served to a client: its table is on its driver's heap, and remote
    /// clients are not in scope of the design
    /// (`quantstratum-docs: karyos/design/conflated-network-images.md`,
    /// (c); owner item 7, karyos#637). The driver in the process gives it
    /// (`EmbeddedDriver::add_network_subscription_conflated`).
    ///
    /// # Errors
    ///
    /// As [`Client::add_conflated_subscription_with`].
    pub fn add_conflated_subscription(
        &mut self,
        uri: &str,
        stream_id: StreamId,
    ) -> Result<ConflatedSubscription, ClientError> {
        self.add_conflated_subscription_with(uri, stream_id, ConflatedOptions::default())
    }

    /// As [`Client::add_conflated_subscription`], with the view's poll
    /// budget and the limits its table must be within.
    ///
    /// # Errors
    ///
    /// [`ClientError::UnsupportedChannel`] for a URI other than
    /// `karyos:ipc` (a network view is the embedded driver's, above),
    /// before anything is requested;
    /// [`ClientError::Conductor`] for a request that cannot be submitted,
    /// [`ClientError::Timeout`], [`ClientError::Refused`] (a stream without
    /// a table, or an in-process client), and on Linux
    /// `ClientError::Attach` (a table past the limits included).
    pub fn add_conflated_subscription_with(
        &mut self,
        uri: &str,
        stream_id: StreamId,
        options: ConflatedOptions,
    ) -> Result<ConflatedSubscription, ClientError> {
        if !uri.starts_with("karyos:ipc") {
            return Err(ClientError::UnsupportedChannel { detail: 0 });
        }
        // Session 0: the driver resolves the stream, as for an IPC
        // subscription.
        let stream = StreamKey {
            stream_id: stream_id.get(),
            session_id: 0,
        };
        let sequence = self.connection.add_conflated_subscription(stream)?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => self.connection.conflated_subscription(*outcome, options),
            // Only a network subscription's grant is one.
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// Registers an application counter named `label` (R-CORE-3): a cell of
    /// the driver's client counters region, keyed to this client and to no
    /// stream, of `kind`'s type id. The management agent, its Prometheus
    /// endpoint and `karyos-stat` show it with its label. It lives until the
    /// handle is released or dropped, and at the latest until this client
    /// goes, when the driver frees the cells it still holds.
    ///
    /// The bound is the driver's `max_counters_per_client` (64 by default),
    /// shared with every other counter of this client, such as those of
    /// its conflated views: an application counter takes one of those
    /// cells, and past the bound registration is refused.
    ///
    /// Updating the counter ([`ClientCounterHandle::increment`],
    /// [`ClientCounterHandle::set`]) writes the cell directly: it allocates
    /// nothing and does not go through the driver's conductor.
    ///
    /// # Errors
    ///
    /// [`ClientError::DuplicateCounter`] when this client holds a live
    /// application counter of the same label and kind, whose export would
    /// repeat its series, before anything is requested;
    /// [`ClientError::Conductor`] with `ConductorError::LabelTooLong` for a
    /// label of more than 64 bytes, before anything is requested: a label is
    /// never truncated; [`ClientError::Refused`] with
    /// `ErrorCode::ResourcesUnavailable` past the bound or when the region
    /// has no free cell; [`ClientError::Timeout`], and the other
    /// [`ClientError::Conductor`] errors.
    pub fn add_counter(
        &mut self,
        label: &str,
        kind: CounterKind,
    ) -> Result<ClientCounterHandle, ClientError> {
        self.applications
            .retain(|(_, _, name)| name.strong_count() > 0);
        if self
            .applications
            .iter()
            .any(|(held, held_kind, _)| held == label && *held_kind == kind)
        {
            return Err(ClientError::DuplicateCounter);
        }
        let sequence = self
            .connection
            .allocate_counter(kind.type_id(), label, 0, 0)?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => match *outcome {
                Outcome::Counter(handle) => {
                    let name = Arc::new(());
                    self.applications
                        .push((label.to_owned(), kind, Arc::downgrade(&name)));
                    Ok(handle.named(name))
                }
                other => Err(refusal(&other)),
            },
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// Registers an application trace point named `label` (R-CORE-1,
    /// `quantstratum-docs: karyos/design/trace-records.md`, "Point
    /// names"): a cell of the driver's client counters region of type id 8,
    /// whose value is the id the driver assigns, never reused within its
    /// instance. Records carry the id; the agent's trace export names it
    /// with `label` and this client.
    ///
    /// The bounds are the driver's: `max_trace_points_per_client` live
    /// points (16 by default), `max_trace_point_registrations_per_client`
    /// over this client's life (256), and `max_counters_per_client`, whose
    /// cells the points share.
    ///
    /// # Errors
    ///
    /// [`ClientError::InvalidLabel`] for a label that is empty, longer than
    /// 64 bytes or holds a control character, and
    /// [`ClientError::DuplicateTracePoint`] when this client holds a live
    /// point of the same label, both before anything is requested;
    /// [`ClientError::Refused`] with `ErrorCode::ResourcesUnavailable` past
    /// a bound or with no free cell, and with
    /// `ErrorCode::TracePointIdsExhausted` once the instance assigned every
    /// id; [`ClientError::Timeout`], and the [`ClientError::Conductor`]
    /// errors.
    pub fn add_trace_point(&mut self, label: &str) -> Result<TracePointHandle, ClientError> {
        if !crate::counter::valid_point_label(label) {
            return Err(ClientError::InvalidLabel);
        }
        self.points.retain(|(_, name)| name.strong_count() > 0);
        if self.points.iter().any(|(held, _)| held == label) {
            return Err(ClientError::DuplicateTracePoint);
        }
        let sequence = self.connection.allocate_counter(
            karyos_sys::counters::TYPE_TRACE_POINT,
            label,
            0,
            0,
        )?;
        match self.wait(sequence)? {
            Found::Outcome(outcome) => match *outcome {
                Outcome::Counter(handle) => {
                    // The driver published the id with the cell, before
                    // its answer.
                    let Some(id) = u16::try_from(handle.value()).ok().filter(|id| *id != 0) else {
                        return Err(ClientError::Unknown);
                    };
                    let name = Arc::new(());
                    self.points.push((label.to_owned(), Arc::downgrade(&name)));
                    Ok(TracePointHandle::new(
                        handle.named(name),
                        id,
                        self.connection.client_id(),
                    ))
                }
                other => Err(refusal(&other)),
            },
            Found::Network(..) => Err(ClientError::Unknown),
        }
    }

    /// Serves the connection once without waiting: completions, driver
    /// events, the images of network subscriptions, the removal of dropped
    /// ones and, for a remote client, the cutovers of its handles. Returns
    /// whether any completion or event was served.
    pub fn poll(&mut self) -> bool {
        let (served, _) = self.service(None);
        served
    }

    /// Serves until request `sequence` completes or the timeout passes.
    fn wait(&mut self, sequence: u64) -> Result<Found<C::Terms>, ClientError> {
        let start = Instant::now();
        let mut idle = 0u32;
        loop {
            let (served, found) = self.service(Some(sequence));
            if let Some(found) = found {
                return Ok(found);
            }
            if start.elapsed() >= self.context.timeout {
                return Err(ClientError::Timeout);
            }
            if served {
                idle = 0;
            }
            self.context.idle.idle(idle);
            // Past the yields every count sleeps alike, so it stops there.
            idle = (idle + 1).min(YIELDS_BEFORE_SLEEP);
        }
    }

    /// Serves the connection once; returns whether anything was served and
    /// the completion of `wanted`, when it arrived.
    fn service(&mut self, wanted: Option<u64>) -> (bool, Option<Found<C::Terms>>) {
        self.connection.drain_abandoned();
        self.serve_targets();
        let mut completions = core::mem::take(&mut self.completions);
        let mut events = core::mem::take(&mut self.events);
        // At most one queue of events per service: none is dropped before
        // it is taken. Losses show as laps, checked below.
        let _ = self.connection.poll_into(EVENT_QUEUE, &mut completions);
        self.connection.events_into(&mut events);
        let served = !completions.is_empty() || !events.is_empty();
        let mut found = None;
        for completion in completions.drain(..) {
            if Some(completion.sequence) == wanted {
                found = Some(self.found(completion.outcome));
            } else if let Some(outcome) =
                self.target_completed(completion.sequence, completion.outcome)
            {
                // Anything else is an attach, or a late answer released.
                self.attached(Completion {
                    sequence: completion.sequence,
                    outcome,
                });
            }
        }
        for event in events.drain(..) {
            self.event(event);
        }
        let lapped = self.connection.events_dropped() != self.events_dropped
            || self.connection.laps() != self.laps;
        // The images whose last lane was refused as past their last, in
        // this service: handed over only now, after its events, and only
        // if none was lost. The driver answers a lane the image lacks and
        // a lane of an image that retired alike, and announces the
        // retirement first: its `ImageUnavailable` precedes that refusal
        // in the one ordered broadcast, so it was among the events above,
        // or of an earlier service, and took the image's slot and its
        // lanes with it.
        if !lapped {
            self.hand_over_complete();
        }
        // A lap lost what was broadcast meanwhile, image events included:
        // no network subscription can know its images any more.
        let (dropped, laps) = (self.connection.events_dropped(), self.connection.laps());
        if dropped != self.events_dropped || laps != self.laps {
            self.events_dropped = dropped;
            self.laps = laps;
            for network in &mut self.networks {
                network.closed = true;
                network.slots.clear();
                // The lanes attached of images still being attached go
                // with their slots.
                for building in network.building.drain(..) {
                    for (_, subscription) in building.lanes {
                        release_handle(
                            &mut self.connection,
                            &mut self.pending_releases,
                            &mut self.subscription_releases_failed,
                            subscription,
                        );
                    }
                }
                if let Some(inbox) = network.inbox.upgrade() {
                    inbox.update(|state| state.closed = Some(ClientError::EventsLost));
                }
            }
        }
        self.remove_dropped();
        self.completions = completions;
        self.events = events;
        (served, found)
    }

    fn found(&mut self, outcome: Outcome) -> Found<C::Terms> {
        match outcome {
            Outcome::NetworkSubscription {
                registration,
                bound,
            } => {
                // Registered before the events of this service, which may
                // announce its first images.
                let (role, rejoin, reads) = self.adding.take().unwrap_or((
                    SubscriberRole::Required,
                    RejoinPolicy::default(),
                    Reads::First,
                ));
                // Each attach may report a join loss: one per image, or
                // one per lane of an image read on every lane.
                let losses = reads.join_losses(self.context.max_images);
                let inbox = Arc::new(Inbox::with_losses(self.context.max_images, losses));
                let released = image_bin(self.context.max_images);
                self.networks.push(Network {
                    registration,
                    inbox: Arc::downgrade(&inbox),
                    released: Arc::clone(&released),
                    slots: Vec::with_capacity(self.context.max_images),
                    closed: false,
                    role,
                    rejoin,
                    reads,
                    building: Vec::new(),
                });
                Found::Network(registration, bound, inbox, released)
            }
            other => Found::Outcome(Box::new(other)),
        }
    }

    /// Hands an image's grant to its subscription: at once for a
    /// subscription of the first lane. For one of every lane
    /// ([`SubscriptionLanes::Every`]) the grant is one lane's: the next lane is
    /// asked for, and the image is handed over once every lane it has is
    /// attached, so a poll never reads an image without one of its lanes.
    fn attached(&mut self, completion: Completion) {
        let Some(index) = self
            .attaches
            .iter()
            .position(|attach| attach.sequence == completion.sequence)
        else {
            // A late answer to a request that timed out: what it granted
            // is released, so timeouts cannot accumulate driver resources.
            if self.connection.release(completion.outcome) {
                bump(&mut self.late_released);
            }
            return;
        };
        let attach = self.attaches.swap_remove(index);
        let network = self
            .networks
            .iter_mut()
            .find(|network| network.registration == attach.registration);
        let inbox = network.as_ref().and_then(|network| network.inbox.upgrade());
        let (Some(network), Some(inbox), false) = (network, inbox, attach.cancelled) else {
            // Its image retired first, or its subscription is gone: the
            // grant is released, its slot already free.
            let _ = self.connection.release(completion.outcome);
            return;
        };
        let Some(slot) = network
            .slots
            .iter()
            .find(|slot| slot.id == attach.image)
            .copied()
        else {
            let _ = self.connection.release(completion.outcome);
            return;
        };
        // A lane past the image's last is refused as an unknown
        // registration: the end of a lane count the URI does not name. The
        // driver gives that answer whenever it finds no live parent of the
        // image's lane (`image_parent` in `karyos-driver`), so the refusal
        // alone does not say that every lane is attached. Its reasons, for
        // lane 1 and above of an image whose lane 0 was granted:
        //
        // - The image has no such lane. Every lane it has is attached, and
        //   the image is handed over.
        // - The image retired. The driver announces `ImageUnavailable` to
        //   this subscription in the step that retires the image's lanes,
        //   and serves no command within that step, so the event precedes
        //   every refusal the retirement causes in the broadcast, which
        //   responses and events share
        //   (`a_retired_images_unavailable_precedes_the_refusal_of_its_lanes`
        //   in `karyos-driver`). The event cannot go unsent while the
        //   refusal is sent: an event is dropped only by a broadcast that
        //   is closed or out of positions, each for good, and the driver
        //   serves no command without room for its response. So the event
        //   was served in this service or an earlier one and took the
        //   image's slot: the grant is released above, or the image is not
        //   handed over below. A client that lost events is lapped, which
        //   closes the subscription and releases its lanes.
        // - The parent is no live subscription of this client. The driver
        //   removes one at this client's own request, which took the
        //   network entry above, or once it no longer serves the client,
        //   which then reads no response.
        // - The parent is of another endpoint or stream id than the image,
        //   or the id names no image. Neither can be: the driver announced
        //   the image, by that id, to this parent by that same match.
        // - The driver's embedder removed the image's aggregate itself
        //   (`EmbeddedDriver::remove_aggregate` on the handle of
        //   `network_image`; no command reaches it). Its lanes are sealed
        //   as removed with no `ImageUnavailable` first, so the image is
        //   handed over with the lanes attached, and each ends at its seal
        //   and says so. No test holds this case.
        //
        // Hence the image is handed over after the events of this service
        // ([`Client::hand_over_complete`]), and never if its
        // `ImageUnavailable` is among them.
        let past_last = attach.lane != karyos_sys::frame::Lane::ZERO
            && network.reads == Reads::Every { named: None }
            && matches!(
                completion.outcome,
                Outcome::Refused {
                    code: ErrorCode::UnknownRegistration,
                    ..
                }
            );
        if !past_last {
            let Ok(subscription) = self.connection.subscription(completion.outcome) else {
                give_up(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    network,
                    &inbox,
                    slot.id,
                );
                return;
            };
            // Each image takes a copy of its subscription's policy, and so
            // does each lane of one; the add refused a policy that cannot
            // be copied.
            let subscription = match network.rejoin.duplicate() {
                Some(rejoin) => subscription.with_rejoin(rejoin),
                None => subscription,
            };
            // A subscription just attached is open, so it names its lane;
            // one that does not is refused as a failed attach, never given
            // a lane it does not read.
            let Some(lane) = subscription.lane() else {
                release_handle(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    subscription,
                );
                give_up(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    network,
                    &inbox,
                    slot.id,
                );
                return;
            };
            let Reads::Every { named } = network.reads else {
                if let Some(slot) = network.slots.iter_mut().find(|held| held.id == slot.id) {
                    slot.attached = true;
                }
                let image = Image {
                    id: slot.id,
                    registration: slot.image,
                    session_id: slot.session_id,
                    lane,
                    subscription: ImageReader::First(subscription),
                };
                if let Some(reader) = network.hand_over(&inbox, image) {
                    self.release_reader(reader);
                }
                return;
            };
            if !network
                .building
                .iter()
                .any(|building| building.id == slot.id)
            {
                network.building.push(Building {
                    id: slot.id,
                    lanes: Vec::with_capacity(usize::from(karyos_sys::frame::Lane::COUNT)),
                    complete: false,
                });
            }
            let attached = network
                .building
                .iter_mut()
                .find(|building| building.id == slot.id)
                .map_or(0, |building| {
                    building.lanes.push((lane, subscription));
                    building.lanes.len()
                });
            // The next lane: up to the count the URI names, or until the
            // driver refuses one past the image's last.
            let wanted = named.unwrap_or(karyos_sys::frame::Lane::COUNT);
            let next = u8::try_from(attached)
                .ok()
                .filter(|&next| next < wanted)
                .and_then(|next| karyos_sys::frame::Lane::try_new(next).ok());
            if let Some(next) = next {
                match self.connection.add_image_subscription(
                    attach.stream,
                    slot.image,
                    attach.registration,
                    next,
                    network.role,
                ) {
                    Ok(sequence) => self.attaches.push(Attach {
                        sequence,
                        registration: attach.registration,
                        cancelled: false,
                        image: slot.id,
                        lane: next,
                        stream: attach.stream,
                    }),
                    Err(_) => give_up(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        network,
                        &inbox,
                        slot.id,
                    ),
                }
                return;
            }
        }
        if past_last {
            // Not handed over on the refusal alone: see `past_last`.
            match network
                .building
                .iter_mut()
                .find(|building| building.id == slot.id)
            {
                Some(building) => building.complete = true,
                None => give_up(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    network,
                    &inbox,
                    slot.id,
                ),
            }
            return;
        }
        // Every lane the URI names, or a stream can have, was granted.
        self.hand_over_image(attach.registration, slot.id);
    }

    /// Hands over each image that waited for the events of this service
    /// with every lane it has attached ([`Building::complete`]).
    fn hand_over_complete(&mut self) {
        while let Some((registration, id)) = self.networks.iter().find_map(|network| {
            network
                .building
                .iter()
                .find(|building| building.complete)
                .map(|building| (network.registration, building.id))
        }) {
            self.hand_over_image(registration, id);
        }
    }

    /// Hands the image `id` of the network subscription `registration`,
    /// every lane it has being attached, to its subscription: one reader
    /// over them all, under the profile the driver gives the image's
    /// aggregate. All or nothing: when the reader cannot be made, or the
    /// image's slot or its subscription is gone, each lane attached is
    /// released, and none is dropped.
    fn hand_over_image(&mut self, registration: u64, id: u64) {
        let Some(network) = self.networks.iter_mut().find(|network| {
            network.registration == registration
                && network.building.iter().any(|building| building.id == id)
        }) else {
            return;
        };
        let lanes = network.take_building(id);
        let slot = network.slots.iter().find(|slot| slot.id == id).copied();
        let inbox = network.inbox.upgrade();
        let profile = crate::aggregate::image_profile(&lanes);
        let built = match (slot, inbox.as_ref(), profile) {
            (Some(slot), Some(_), Some(profile)) => {
                // Refused only for a lane already closed or a count that
                // is not the profile's, neither of which a set of lanes
                // just attached is.
                AggregateSubscription::of_image(profile, lanes)
                    .map(|reader| (slot, reader))
                    .map_err(|refused| refused.lanes)
            }
            _ => Err(lanes),
        };
        let (slot, reader) = match built {
            Ok(built) => built,
            Err(lanes) => {
                for (_, subscription) in lanes {
                    release_handle(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        subscription,
                    );
                }
                // Its slot is freed and it counts as refused, when it
                // still holds one and its subscription is there to count.
                if let (Some(_), Some(inbox)) = (slot, inbox.as_ref()) {
                    give_up(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        network,
                        inbox,
                        id,
                    );
                }
                return;
            }
        };
        let Some(inbox) = inbox else {
            return;
        };
        if let Some(bin) = reader.leftovers() {
            self.bins.push(Arc::downgrade(bin));
        }
        if let Some(held) = network.slots.iter_mut().find(|held| held.id == id) {
            held.attached = true;
        }
        let image = Image {
            id,
            registration: slot.image,
            session_id: slot.session_id,
            lane: karyos_sys::frame::Lane::ZERO,
            subscription: ImageReader::Every(Box::new(reader)),
        };
        if let Some(reader) = network.hand_over(&inbox, image) {
            self.release_reader(reader);
        }
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::ImageAvailable {
                stream,
                registration,
                image,
                ..
            } => self.image_available(stream, registration, image),
            Event::ImageUnavailable {
                registration,
                image,
                ..
            } => self.image_unavailable(registration, image),
            Event::ImageJoinLoss {
                parent,
                image,
                lane,
                from,
                to,
            } => self.image_join_loss(parent, image, lane, JoinLoss { from, to }),
            _ => {}
        }
    }

    fn image_available(&mut self, stream: StreamKey, registration: u64, image: u64) {
        let Some(network) = self
            .networks
            .iter_mut()
            .find(|network| network.registration == registration && !network.closed)
        else {
            return;
        };
        let Some(inbox) = network.inbox.upgrade() else {
            return;
        };
        // An image already holding a slot is not attached twice. Images
        // are told apart by registration: two sources may share an alias.
        if network.slots.iter().any(|slot| slot.image == image) {
            return;
        }
        if network.slots.len() >= self.context.max_images {
            inbox.update(|state| bump(&mut state.refused));
            return;
        }
        match self.connection.add_image_subscription(
            stream,
            image,
            registration,
            karyos_sys::frame::Lane::ZERO,
            network.role,
        ) {
            Ok(sequence) => {
                network.slots.push(Slot {
                    id: sequence,
                    image,
                    session_id: stream.session_id,
                    attached: false,
                });
                self.attaches.push(Attach {
                    sequence,
                    registration,
                    cancelled: false,
                    image: sequence,
                    lane: karyos_sys::frame::Lane::ZERO,
                    stream,
                });
            }
            Err(_) => inbox.update(|state| bump(&mut state.refused)),
        }
    }

    /// An attach of the network subscription `parent` started above its
    /// lane's join (ADR-0100): the subscription reports it with its next
    /// image changes. One beyond `max_images` pending is dropped, counted
    /// as a lost change.
    fn image_join_loss(
        &mut self,
        parent: u64,
        image: u64,
        lane: karyos_sys::frame::Lane,
        loss: JoinLoss,
    ) {
        let Some(network) = self
            .networks
            .iter()
            .find(|network| network.registration == parent && !network.closed)
        else {
            return;
        };
        let Some(inbox) = network.inbox.upgrade() else {
            return;
        };
        // The attach it belongs to: the slot requested for that image.
        let Some(slot) = network.slots.iter().find(|slot| slot.image == image) else {
            inbox.update(|state| {
                state.join_losses_dropped = state.join_losses_dropped.saturating_add(1);
            });
            return;
        };
        let pending = PendingLoss {
            id: slot.id,
            session_id: slot.session_id,
            registration: image,
            lane,
            loss,
        };
        inbox.update(|state| {
            if state.join_losses.len() < state.join_losses.capacity() {
                state.join_losses.push(pending);
            } else {
                state.join_losses_dropped = state.join_losses_dropped.saturating_add(1);
            }
        });
    }

    fn image_unavailable(&mut self, registration: u64, image: u64) {
        let Some(network) = self
            .networks
            .iter_mut()
            .find(|network| network.registration == registration && !network.closed)
        else {
            return;
        };
        // Only an image holding a slot frees one; a refused one held none.
        let Some(index) = network.slots.iter().position(|slot| slot.image == image) else {
            return;
        };
        let slot = network.slots.swap_remove(index);
        if slot.attached {
            // Released outside the inbox's lock: removing a subscription
            // ends its lease, which the subscription's own poll must never
            // wait behind.
            if let Some(reader) = network
                .inbox
                .upgrade()
                .and_then(|inbox| inbox.retire(slot.id))
            {
                self.release_reader(reader);
            }
        } else {
            // Never handed over, so never reported attached. A lane of it
            // attached before the retirement may have reported a join
            // loss (an image read on every lane waits for its last lane):
            // the loss goes with the slot, counted as a lost change. Left
            // in the inbox it would be reported by nothing and hold its
            // place in the bounded list for good.
            if let Some(inbox) = network.inbox.upgrade() {
                inbox.forget_losses(slot.id);
            }
            // Its attach in flight is cancelled: of its first lane, or of
            // a later one, whose earlier lanes are released here.
            if let Some(attach) = self
                .attaches
                .iter_mut()
                .find(|attach| attach.image == slot.id)
            {
                attach.cancelled = true;
            }
            for (_, subscription) in network.take_building(slot.id) {
                release_handle(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    subscription,
                );
            }
        }
    }

    /// Releases `subscription`, keeping it to try again when its removal
    /// cannot be submitted now.
    fn release(&mut self, subscription: ClientSubscription<C::Terms>) {
        release_handle(
            &mut self.connection,
            &mut self.pending_releases,
            &mut self.subscription_releases_failed,
            subscription,
        );
    }

    /// Releases the handles of `image`, each as [`Client::release`].
    fn release_reader(&mut self, image: ImageReader<C::Terms>) {
        release_image(
            &mut self.connection,
            &mut self.pending_releases,
            &mut self.subscription_releases_failed,
            image,
        );
    }

    /// The releases a full ring or the pending limit held back, tried
    /// again, at most [`RELEASE_RETRIES`] per service. The first one still
    /// refused stops the round: the ring or the limit is still full, so
    /// the rest wait for the next service. Popped and pushed back in place,
    /// so a backlog under sustained backpressure never allocates.
    fn retry_releases(&mut self) {
        for _ in 0..RELEASE_RETRIES {
            let Some(subscription) = self.pending_releases.pop() else {
                return;
            };
            match self.connection.release_subscription(subscription) {
                ReleaseOutcome::Submitted => {}
                ReleaseOutcome::Retry(subscription) => {
                    self.pending_releases.push(subscription);
                    return;
                }
                ReleaseOutcome::Dropped => bump(&mut self.subscription_releases_failed),
            }
        }
    }

    /// The releases not submitted yet (karyos#1067).
    #[must_use]
    pub fn pending_releases(&self) -> usize {
        self.pending_releases.len()
    }

    /// Releases the image handles the subscriptions let go of, then removes
    /// the network subscriptions whose handle was dropped.
    fn remove_dropped(&mut self) {
        self.retry_releases();
        // What the polls of the every-lane readers left, which a poll
        // never frees: dropped here, on the control path, outside each
        // bin's lock. A reader that is gone took its bin with it.
        let emptied = &mut self.emptied;
        self.bins.retain(|bin| match bin.upgrade() {
            Some(bin) => {
                crate::aggregate::empty_leftovers(&bin, emptied);
                true
            }
            None => false,
        });
        for network in &self.networks {
            // Drained in place: the bin keeps its reserved capacity, so a
            // later poll that releases an image never allocates.
            let mut released = network
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for image in released.drain(..) {
                release_image(
                    &mut self.connection,
                    &mut self.pending_releases,
                    &mut self.subscription_releases_failed,
                    image,
                );
            }
        }
        // A dropped subscription's images still being attached: the lanes
        // attached so far are released with it.
        for network in &mut self.networks {
            if network.inbox.strong_count() > 0 {
                continue;
            }
            for building in network.building.drain(..) {
                for (_, subscription) in building.lanes {
                    release_handle(
                        &mut self.connection,
                        &mut self.pending_releases,
                        &mut self.subscription_releases_failed,
                        subscription,
                    );
                }
            }
        }
        let removals = &mut self.removals;
        self.networks.retain(|network| {
            let live = network.inbox.strong_count() > 0;
            if !live {
                removals.push(network.registration);
            }
            live
        });
        let connection = &mut self.connection;
        // What cannot be submitted now is tried again at the next service.
        self.removals.retain(|&registration| {
            connection
                .remove_network_subscription(registration)
                .is_err()
        });
    }
}

impl<T: TermBytes> Drop for Images<T> {
    /// The images still read go to the client to release with the
    /// network subscription.
    fn drop(&mut self) {
        let images = core::mem::take(&mut self.images);
        self.release(images);
        let held = core::mem::take(&mut self.held);
        self.release(
            held.into_iter()
                .filter_map(|held| match held {
                    Held::Retiring(image, _) => Some(image),
                    Held::Change(_) | Held::Retired(..) => None,
                })
                .collect(),
        );
        let arrived = {
            let mut state = self
                .inbox
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Under the same lock as the take: the client can still reach
            // the inbox until this subscription's handle on it goes, after
            // this body, and an image it attaches meanwhile goes back to
            // it ([`Inbox::arrive`], karyos#1431).
            state.dropped = true;
            core::mem::take(&mut state.arrived)
        };
        self.release(arrived);
    }
}

/// A subscription of a [`Client`].
#[derive(Debug)]
pub struct Subscription<T: TermBytes> {
    kind: Kind<T>,
}

#[derive(Debug)]
enum Kind<T: TermBytes> {
    Stream(Box<ClientSubscription<T>>),
    /// Every lane of one `karyos:ipc` stream.
    Lanes(Box<Lanes<T>>),
    Images(Images<T>),
}

/// Every lane of one `karyos:ipc` stream, read as one subscription
/// ([`SubscriptionLanes::Every`]).
#[derive(Debug)]
struct Lanes<T: TermBytes> {
    lanes: AggregateSubscription<T>,
    /// The ends of its lanes not yet taken as image changes
    /// ([`Subscription::next_image_change`]), oldest first: one per lane
    /// at most, so reserved for them all and never full.
    ends: std::collections::VecDeque<ImageChange>,
}

impl<T: TermBytes> Lanes<T> {
    fn new(lanes: AggregateSubscription<T>) -> Self {
        Self {
            lanes,
            ends: std::collections::VecDeque::with_capacity(usize::from(
                karyos_sys::frame::Lane::COUNT,
            )),
        }
    }

    /// One poll of the lanes: with `hold`, without moving to a successor
    /// mapping. What one lane reports names it, and its end is queued as
    /// an image change; the stream's end, said again by each poll once
    /// every lane has ended, is lane 0's and names no lane, as a stream
    /// subscription's. Never allocates.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    fn poll<H>(
        &mut self,
        handler: H,
        limit: MessageLimit,
        hold: bool,
    ) -> Result<SubscriptionPoll, SubscriptionError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        let (summary, reported) =
            match ImageReader::poll_lanes(&mut self.lanes, handler, limit, hold) {
                Ok(polled) => polled,
                Err(error) => {
                    return Err(SubscriptionError::Poll {
                        session_id: None,
                        image: None,
                        delivered: error.summary.delivered,
                        error,
                    });
                }
            };
        let lane = reported.lane.filter(|_| !reported.again);
        let ended = summary.closed.is_some()
            || summary.revoked.is_some()
            || summary.closed_by_overrun.is_some();
        if let Some(lane) = lane
            && ended
            && self.ends.len() < self.ends.capacity()
        {
            self.ends.push_back(ImageChange {
                image_id: 0,
                session_id: self.lanes.session_id(),
                lane,
                available: false,
                registration: None,
                end: summary
                    .closed
                    .zip(summary.close_reason)
                    .map(|(position, reason)| ImageEnd::new(reason, Some(position))),
                join_loss: None,
            });
        }
        Ok(SubscriptionPoll {
            delivered: summary.delivered,
            stopped_at_seal: summary.stopped_at_seal,
            stopped: stopped(&summary).then_some(ImageStop {
                session_id: None,
                lane,
                image: None,
                image_id: None,
                fallen_back: None,
                summary,
            }),
        })
    }
}

#[derive(Debug)]
struct Images<T: TermBytes> {
    registration: u64,
    /// The bound local address the driver reported in the grant.
    bound: Option<SocketAddr>,
    inbox: Arc<Inbox<T>>,
    /// Where it hands the image handles it lets go of to the client.
    released: Released<T>,
    /// Reserved for `max_images`: adopting never reallocates.
    images: Vec<Image<T>>,
    /// The image the next poll starts at.
    next: usize,
    closed: Option<ClientError>,
    /// The image changes not yet drained, oldest first, at most
    /// `max_changes`. Full, the oldest goes.
    changes: std::collections::VecDeque<ImageChange>,
    /// `3 * max_images`, which bounds one adoption: retirements, arrivals
    /// and, with a close, every image left; four times that for a
    /// subscription of every lane, whose retirements may each be reported
    /// lane by lane. The queue was reserved to it (its capacity may be
    /// larger; this is the bound).
    max_changes: usize,
    /// The changes dropped from a full queue.
    changes_lost: u64,
    /// The changes that wait, in order, behind the queue: behind a retired
    /// image whose clean end is sealed but not positioned yet, which waits
    /// for the position so that it never reports a clean end at position 0
    /// that is not (karyos#1067), and behind a full queue. They go to the
    /// queue in order while it has room, up to a retirement that still
    /// waits, so none overtakes another (karyos#1419). Bounded by
    /// `max_changes`, or by what was reserved if that is less: a change
    /// that finds it at its bound sends its front to the queue first, the
    /// one way a change is lost (from a full queue). It never grows.
    held: std::collections::VecDeque<Held<T>>,
}

/// A change waiting in the hold, in order.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "held in a queue reserved at creation: boxing the image would allocate on the poll path"
)]
enum Held<T: TermBytes> {
    /// A change ready, waiting behind an earlier one or for room.
    Change(ImageChange),
    /// A retired image's change, ready, with the ends of its lanes after
    /// the first when its retirement is reported lane by lane
    /// ([`ImageReader::later_ends`]): their changes follow it into the
    /// queue, together.
    Retired(ImageChange, LaterEnds),
    /// A retired image and the adoptions it has waited.
    Retiring(Image<T>, u32),
}

/// Adoptions a retired image's change waits for its seal's position
/// before it goes without one.
const ENDING_ADOPTIONS: u32 = 10_000;

/// A stream subscription taken outside [`Client::add_subscription`], such
/// as a replay target granted by [`Client::replay_targets`], as a
/// facade subscription: it polls as any stream subscription does, and
/// [`Client::remove_subscription`] releases it.
impl<T: TermBytes> From<ClientSubscription<T>> for Subscription<T> {
    fn from(subscription: ClientSubscription<T>) -> Self {
        Self {
            kind: Kind::Stream(Box::new(subscription)),
        }
    }
}

impl<T: TermBytes> Subscription<T> {
    /// The network subscription's registration; `None` for a stream.
    #[must_use]
    pub fn registration(&self) -> Option<u64> {
        match &self.kind {
            Kind::Stream(_) | Kind::Lanes(_) => None,
            Kind::Images(images) => Some(images.registration),
        }
    }

    /// The session id of the stream a `karyos:ipc` subscription reads, of
    /// one lane or of every lane; `None` for a network subscription, whose
    /// images each have their own, and for a stream subscription that
    /// holds no mapping any more (its rejoin policy closed it).
    #[must_use]
    pub fn stream_session_id(&self) -> Option<i32> {
        match &self.kind {
            Kind::Stream(subscription) => subscription.stream_key().map(|key| key.session_id),
            Kind::Lanes(lanes) => Some(lanes.lanes.session_id()),
            Kind::Images(_) => None,
        }
    }

    /// The network subscription's bound local address, as the driver's
    /// socket reports it after the bind: a unicast subscription's
    /// endpoint, a multicast one's group address with the bound port (not
    /// the interface). An IPv6 address keeps its scope id; its flow
    /// information is not carried. `None` for a stream, or when the driver
    /// reports none.
    #[must_use]
    pub fn bound_address(&self) -> Option<SocketAddr> {
        match &self.kind {
            Kind::Stream(_) | Kind::Lanes(_) => None,
            Kind::Images(images) => images.bound,
        }
    }

    /// The images attached, which is what a poll reads now; 1 for a
    /// stream. The count can move before the change that reports it: an
    /// image leaves it as its retirement is adopted and joins it as it
    /// arrives, while the change may still wait, as
    /// [`Subscription::image_changes`] says. To know that an image was
    /// reported, drain the changes; do not wait for the count.
    #[must_use]
    pub fn image_count(&self) -> usize {
        match &self.kind {
            Kind::Stream(_) | Kind::Lanes(_) => 1,
            Kind::Images(images) => images.images.len(),
        }
    }

    /// Images refused: announced beyond [`Context::max_images`], or whose
    /// attach failed. Always 0 for a stream.
    #[must_use]
    pub fn images_refused(&self) -> u64 {
        match &self.kind {
            Kind::Stream(_) | Kind::Lanes(_) => 0,
            Kind::Images(images) => images.inbox.refused(),
        }
    }

    /// Presents to `each`, oldest first, the images attached and retired
    /// since the last call, and forgets them: a network subscription's
    /// images as it adopts them, each with its attach id. Nothing for a
    /// stream. It allocates nothing.
    ///
    /// The changes come in the order they happened, always. A change can
    /// come after [`Subscription::image_count`] moved: the change of a
    /// retired image whose clean end is sealed waits until that end is
    /// positioned, so that it carries the position (the driver announces
    /// the retirement first), and every later change waits behind it, an
    /// arrival's too. A change also waits while the queue is full; the
    /// queue holds `max_changes`, three times [`Context::max_images`],
    /// changes (twelve times for a subscription of every lane,
    /// [`SubscriptionLanes::Every`], whose retirement may be reported lane
    /// by lane: those changes go to the queue together, once it has room
    /// for them all). What waits goes to the queue in order as it has room, at
    /// an adoption: the subscription adopts at each poll and at each call
    /// that takes a change.
    ///
    /// What waits is bounded by `max_changes` too. A change that finds it
    /// full first sends the oldest that waits to the queue, and if the
    /// queue is full its oldest change is dropped, counted by
    /// [`Subscription::image_changes_lost`]. That is the only way an
    /// adopted change is lost: an application that has taken every change
    /// loses none in an adoption unless that adoption brings more than
    /// `2 * max_changes` changes less the changes still waiting. (The count
    /// also takes in the join losses dropped before an adoption: an
    /// image's that retires before it is taken, and those the client has
    /// no room or no attach to keep for.)
    ///
    /// A retirement can be reported without its position in three cases:
    /// when it has been the first of those that wait through 10 000
    /// adoptions (one behind it starts that count when it becomes the
    /// first); when it is the oldest that waits and a change finds what
    /// waits full; and when the subscription closes: then no retirement
    /// waits for its position, and every change of the close goes by the
    /// same rule, waiting only for room. In each, the retirement goes as
    /// it is: if its end was positioned meanwhile, the change carries the
    /// position.
    ///
    /// So the count and the changes answer two questions. The count at 0
    /// says that no image is polled now, not that the retirements were
    /// reported; one image's retirement, known by its `image_id`, says
    /// that this image is reported, not that no other is attached. An
    /// application that needs both checks both, and minds
    /// [`Subscription::image_changes_lost`], since a dropped change is
    /// not seen.
    pub fn image_changes(&mut self, each: &mut dyn FnMut(ImageChange)) {
        while let Some(change) = self.next_image_change() {
            each(change);
        }
    }

    /// The oldest image change not yet drained, taken: one at a time, as
    /// [`Subscription::image_changes`] gives them all. A subscription of
    /// every lane of a `karyos:ipc` stream gives each lane's end here,
    /// once, as a change of image 0 that names the lane
    /// ([`SubscriptionOptions::with_lanes`]). `None` for a subscription
    /// of one lane of a stream, or once none is left, which is not to say that
    /// [`Subscription::image_count`] has no move still to be reported:
    /// a change that waits comes at a later call. They come in the order
    /// they happened; [`Subscription::image_changes`] says when one waits,
    /// when one is lost and when a retirement can be reported without its
    /// position.
    pub fn next_image_change(&mut self) -> Option<ImageChange> {
        match &mut self.kind {
            Kind::Stream(_) => None,
            Kind::Lanes(lanes) => lanes.ends.pop_front(),
            Kind::Images(images) => {
                images.adopt();
                images.changes.pop_front()
            }
        }
    }

    /// Image changes dropped before they were taken: from a full queue
    /// while what waits is full too, and join losses that never reached
    /// an adoption ([`Subscription::image_changes`]); it holds at
    /// `u64::MAX`.
    #[must_use]
    pub fn image_changes_lost(&self) -> u64 {
        match &self.kind {
            Kind::Stream(_) | Kind::Lanes(_) => 0,
            Kind::Images(images) => images.changes_lost,
        }
    }

    /// [`Subscription::poll`], with a handler that may decline a message,
    /// as [`ClientSubscription::poll_taking`]: the poll stops there, and a
    /// required reader's message waits for the next poll, which starts at
    /// that image. What the earlier images delivered stays taken.
    ///
    /// # Errors
    ///
    /// As [`Subscription::poll`].
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    pub fn poll_taking<H>(
        &mut self,
        mut handler: H,
        limit: MessageLimit,
    ) -> Result<SubscriptionPoll, SubscriptionError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        match &mut self.kind {
            Kind::Stream(subscription) => match subscription.poll_taking(&mut handler, limit) {
                Ok(summary) => Ok(SubscriptionPoll {
                    delivered: summary.delivered,
                    stopped_at_seal: summary.stopped_at_seal,
                    stopped: stopped(&summary).then_some(ImageStop {
                        session_id: None,
                        lane: None,
                        image: None,
                        image_id: None,
                        fallen_back: None,
                        summary,
                    }),
                }),
                Err(error) => Err(SubscriptionError::Poll {
                    session_id: None,
                    image: None,
                    delivered: error.summary.delivered,
                    error,
                }),
            },
            Kind::Lanes(lanes) => lanes.poll(&mut handler, limit, false),
            Kind::Images(images) => images.poll_taking(&mut handler, limit),
        }
    }

    /// Delivers at most `limit` messages in all to `handler`. A network
    /// subscription polls its images in turn, starting after the image the
    /// last poll ended at, so none starves. It first adopts the images that
    /// have arrived, and moves to a successor mapping at a seal within the
    /// poll.
    ///
    /// # Errors
    ///
    /// [`SubscriptionError::Closed`] once the subscription is closed, and
    /// [`SubscriptionError::Poll`] when an image's poll fails.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    pub fn poll<H>(
        &mut self,
        handler: H,
        limit: MessageLimit,
    ) -> Result<SubscriptionPoll, SubscriptionError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        self.poll_with(handler, limit, false)
    }

    /// Adopts what the subscription's handles have been offered since the
    /// last adoption: for a network subscription, the images its client has
    /// attached or retired (as every [`Subscription::poll`] does first),
    /// whose changes queue for [`Subscription::next_image_change`]; and for
    /// every handle that [`Subscription::poll_adopted`] left at a mapping's
    /// seal, its successor mapping, when offered
    /// (`quantstratum-docs: karyos/design/mapping-generations.md`). Never
    /// allocates.
    pub fn adopt(&mut self) {
        match &mut self.kind {
            Kind::Stream(subscription) => subscription.advance(),
            Kind::Lanes(lanes) => lanes.lanes.advance(),
            Kind::Images(images) => {
                images.adopt();
                for image in &mut images.images {
                    image.subscription.advance();
                }
            }
        }
    }

    /// The largest message the subscription can deliver: its stream's for
    /// a `karyos:ipc` subscription; for a network one, the largest of its
    /// adopted images', 0 with none. It changes only at an adoption
    /// ([`Subscription::adopt`]), so a caller that adopts, reads it and
    /// then polls with [`Subscription::poll_adopted`] never sees a larger
    /// message in that poll (quantstratum-docs:
    /// karyos/design/ffi-gap-analysis.md §4.4, the C ABI's private copy).
    #[must_use]
    pub fn max_message_length(&self) -> u32 {
        match &self.kind {
            Kind::Stream(subscription) => subscription.max_message_length(),
            Kind::Lanes(lanes) => lanes.lanes.max_message_length(),
            Kind::Images(images) => images
                .images
                .iter()
                .map(|image| image.subscription.max_message_length())
                .max()
                .unwrap_or(0),
        }
    }

    /// [`Subscription::poll`] without adopting: it polls only the images
    /// already adopted and never moves to a successor mapping, so neither
    /// an image that arrives meanwhile nor a successor offered meanwhile
    /// is read before the next [`Subscription::adopt`]. A handle at the
    /// seal of a mapping with a successor stops there and sets
    /// `stopped_at_seal`: adopt, then poll again. The same handler and the
    /// same acknowledgement as [`Subscription::poll`]; no message is
    /// declined.
    ///
    /// # Errors
    ///
    /// As [`Subscription::poll`].
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    pub fn poll_adopted<H>(
        &mut self,
        handler: H,
        limit: MessageLimit,
    ) -> Result<SubscriptionPoll, SubscriptionError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        self.poll_with(handler, limit, true)
    }

    /// The poll: with `hold`, [`Subscription::poll_adopted`]'s; otherwise
    /// [`Subscription::poll`]'s, which adopts first and moves.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    fn poll_with<H>(
        &mut self,
        mut handler: H,
        limit: MessageLimit,
        hold: bool,
    ) -> Result<SubscriptionPoll, SubscriptionError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        match &mut self.kind {
            Kind::Stream(subscription) => match if hold {
                subscription.poll_holding(&mut handler, limit)
            } else {
                subscription.poll(&mut handler, limit)
            } {
                Ok(summary) => Ok(SubscriptionPoll {
                    delivered: summary.delivered,
                    stopped_at_seal: summary.stopped_at_seal,
                    stopped: stopped(&summary).then_some(ImageStop {
                        session_id: None,
                        lane: None,
                        image: None,
                        image_id: None,
                        fallen_back: None,
                        summary,
                    }),
                }),
                Err(error) => Err(SubscriptionError::Poll {
                    session_id: None,
                    image: None,
                    delivered: error.summary.delivered,
                    error,
                }),
            },
            Kind::Lanes(lanes) => lanes.poll(
                |bytes, info| {
                    handler(bytes, info);
                    true
                },
                limit,
                hold,
            ),
            Kind::Images(images) => {
                if !hold {
                    images.adopt();
                }
                images.poll(&mut handler, limit, hold)
            }
        }
    }
}

impl<T: TermBytes> Images<T> {
    /// Hands `images` to the client to release: removed there, so the
    /// driver forgets their registrations.
    fn release(&self, images: Vec<Image<T>>) {
        if images.is_empty() {
            return;
        }
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        released.extend(images.into_iter().map(|image| image.subscription));
    }

    /// `image`'s change.
    fn change_of(image: &Image<T>, available: bool) -> ImageChange {
        ImageChange {
            image_id: image.id,
            session_id: image.session_id,
            lane: image.lane,
            available,
            registration: Some(image.registration),
            end: if available {
                None
            } else {
                image.subscription.terminal_seal()
            },
            join_loss: None,
        }
    }

    /// Queues `change`, dropping the oldest when full: never allocates.
    fn queue(
        changes: &mut std::collections::VecDeque<ImageChange>,
        max: usize,
        lost: &mut u64,
        change: ImageChange,
    ) {
        if changes.len() >= max && changes.pop_front().is_some() {
            bump(lost);
        }
        if changes.len() < max {
            changes.push_back(change);
        }
    }

    /// Places `image`'s change ([`Self::place`]): never allocates.
    fn change(
        changes: &mut std::collections::VecDeque<ImageChange>,
        held: &mut std::collections::VecDeque<Held<T>>,
        max: usize,
        lost: &mut u64,
        released: &mut Vec<ImageReader<T>>,
        image: &Image<T>,
        available: bool,
    ) {
        let change = Self::change_of(image, available);
        let entry = if available {
            Held::Change(change)
        } else {
            Self::retirement(change, image.subscription.later_ends())
        };
        Self::place(changes, held, max, lost, released, entry);
    }

    /// The entry of a retired image's `change`: with the ends of its
    /// further lanes when the retirement is reported lane by lane, and the
    /// change alone otherwise.
    fn retirement(change: ImageChange, later: LaterEnds) -> Held<T> {
        if later.iter().any(Option::is_some) {
            Held::Retired(change, later)
        } else {
            Held::Change(change)
        }
    }

    /// Puts `entry` where it belongs, the one way into the queue and the
    /// hold (karyos#1419): behind what waits in the hold, which then moves
    /// to the queue in order while the queue has room ([`Self::advance`]).
    /// So no change overtakes an earlier one.
    ///
    /// The hold's bound is `max`, or what was reserved for it if that is
    /// less. A change that finds the hold at its bound first sends the
    /// hold's front to the queue, the one forced move: a retirement goes
    /// as it is, without the position it waited for unless that came
    /// meanwhile, and a full queue drops its oldest, counted. That is the
    /// only place a change is lost, so none is while the queue and the
    /// hold have room between them. Neither grows: the push comes after
    /// the forced move, within what was reserved.
    fn place(
        changes: &mut std::collections::VecDeque<ImageChange>,
        held: &mut std::collections::VecDeque<Held<T>>,
        max: usize,
        lost: &mut u64,
        released: &mut Vec<ImageReader<T>>,
        entry: Held<T>,
    ) {
        let bound = max.min(held.capacity());
        if bound == 0 {
            // Nothing can wait: every entry is a forced move.
            Self::out(changes, max, lost, released, entry);
            return;
        }
        if held.len() >= bound
            && let Some(front) = held.pop_front()
        {
            Self::out(changes, max, lost, released, front);
        }
        held.push_back(entry);
        Self::advance(changes, held, max, lost, released);
    }

    /// Moves the hold's front to the queue, in order, while the queue has
    /// room and the front does not wait ([`Self::moves`]). Never drops a
    /// change.
    fn advance(
        changes: &mut std::collections::VecDeque<ImageChange>,
        held: &mut std::collections::VecDeque<Held<T>>,
        max: usize,
        lost: &mut u64,
        released: &mut Vec<ImageReader<T>>,
    ) {
        // The queue takes an entry whole: a retirement reported lane by
        // lane is several changes, which stay together.
        while held.front().is_some_and(|entry| {
            Self::moves(entry)
                && changes
                    .len()
                    .checked_add(Self::weight(entry))
                    .is_some_and(|after| after <= max)
        }) {
            if let Some(entry) = held.pop_front() {
                Self::out(changes, max, lost, released, entry);
            }
        }
    }

    /// The changes `entry` puts in the queue: one, and one more per lane
    /// end a retirement reports after its first.
    fn weight(entry: &Held<T>) -> usize {
        let later = match entry {
            Held::Change(_) => return 1,
            Held::Retired(_, later) => *later,
            Held::Retiring(image, _) => image.subscription.later_ends(),
        };
        // At most `LATER_LANES + 1`.
        later.iter().flatten().count().checked_add(1).unwrap_or(1)
    }

    /// Whether a held entry can go to the queue once it has room: a
    /// change, or a retirement whose clean end is positioned, or that has
    /// waited [`ENDING_ADOPTIONS`] adoptions at the front of the hold.
    fn moves(entry: &Held<T>) -> bool {
        match entry {
            Held::Change(_) | Held::Retired(..) => true,
            Held::Retiring(image, waited) => {
                *waited >= ENDING_ADOPTIONS || !Self::unpositioned(image)
            }
        }
    }

    /// Whether an end `image` reports is sealed and still not positioned
    /// ([`ImageReader::unpositioned`]).
    fn unpositioned(image: &Image<T>) -> bool {
        image.subscription.unpositioned()
    }

    /// Queues what `entry` reports, dropping the queue's oldest when it is
    /// full; a retired image's handle goes to the client's bin.
    fn out(
        changes: &mut std::collections::VecDeque<ImageChange>,
        max: usize,
        lost: &mut u64,
        released: &mut Vec<ImageReader<T>>,
        entry: Held<T>,
    ) {
        match entry {
            Held::Change(change) => Self::queue(changes, max, lost, change),
            Held::Retired(change, later) => Self::retired(changes, max, lost, change, later),
            Held::Retiring(image, _) => {
                let later = image.subscription.later_ends();
                Self::retired(changes, max, lost, Self::change_of(&image, false), later);
                released.push(image.subscription);
            }
        }
    }

    /// Queues a retired image's `change` and, after it, one change per
    /// lane end of `later`: the same image, retired, naming that lane and
    /// carrying its end.
    fn retired(
        changes: &mut std::collections::VecDeque<ImageChange>,
        max: usize,
        lost: &mut u64,
        change: ImageChange,
        later: LaterEnds,
    ) {
        Self::queue(changes, max, lost, change);
        for (lane, end) in later.into_iter().flatten() {
            Self::queue(
                changes,
                max,
                lost,
                ImageChange {
                    lane,
                    end,
                    ..change
                },
            );
        }
    }

    /// Reports the pending join losses whose image is attached (taken),
    /// each as a change of that image, available, carrying the range, in
    /// the order they came, so the lanes of one image keep theirs; the
    /// others stay pending until their image arrives.
    fn report_losses(
        &mut self,
        pending: &mut Vec<PendingLoss>,
        released: &mut Vec<ImageReader<T>>,
    ) {
        let mut index = 0;
        while let Some(loss) = pending.get(index).copied() {
            if !self.images.iter().any(|image| image.id == loss.id) {
                index += 1;
                continue;
            }
            // Order kept: a control path over a bounded list.
            let _ = pending.remove(index);
            let change = ImageChange {
                image_id: loss.id,
                session_id: loss.session_id,
                lane: loss.lane,
                available: true,
                registration: Some(loss.registration),
                end: None,
                join_loss: Some(loss.loss),
            };
            Self::place(
                &mut self.changes,
                &mut self.held,
                self.max_changes,
                &mut self.changes_lost,
                released,
                Held::Change(change),
            );
        }
    }

    /// Takes what the client handed over.
    fn adopt(&mut self) {
        self.settle_held();
        if !self.inbox.changed.swap(false, Ordering::Acquire) {
            return;
        }
        // The inbox's lock is held through the adoption, while this
        // subscription's own fields change: a second handle on the inbox
        // (a reference count, no allocation) keeps the two borrows apart.
        let inbox = Arc::clone(&self.inbox);
        let mut state = inbox
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Keyed by attach id: a session retired and announced again is a
        // new image, whatever the order of the two. What it lets go of goes
        // straight to the client's bin, reserved for all that can come
        // before the client drains it ([`bin_reserve`], karyos#1431).
        // The bin is locked before the first report of losses, since a
        // change that finds the hold at its bound can send a held image's
        // handle there (karyos#1419): the inbox's state, then the bin, as
        // before.
        let bin = Arc::clone(&self.released);
        let mut released = bin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // An attach's join loss (ADR-0100) goes after its image's attach
        // and before its retirement: those of images taken earlier first.
        self.report_losses(&mut state.join_losses, &mut released);
        for id in state.retired.drain(..) {
            if let Some(index) = self.images.iter().position(|image| image.id == id) {
                let image = self.images.remove(index);
                // An end this retirement reports is sealed and still not
                // positioned (lane 0, or any further lane of an every-lane
                // image): its change waits for the position
                // (karyos#1067, karyos#1479).
                if Self::unpositioned(&image) {
                    Self::place(
                        &mut self.changes,
                        &mut self.held,
                        self.max_changes,
                        &mut self.changes_lost,
                        &mut released,
                        Held::Retiring(image, 0),
                    );
                    continue;
                }
                Self::change(
                    &mut self.changes,
                    &mut self.held,
                    self.max_changes,
                    &mut self.changes_lost,
                    &mut released,
                    &image,
                    false,
                );
                released.push(image.subscription);
            }
        }
        for image in &state.arrived {
            Self::change(
                &mut self.changes,
                &mut self.held,
                self.max_changes,
                &mut self.changes_lost,
                &mut released,
                image,
                true,
            );
        }
        self.images.append(&mut state.arrived);
        // Join losses of images attached by now, the new ones included.
        self.report_losses(&mut state.join_losses, &mut released);
        if state.join_losses_dropped > 0 {
            self.changes_lost = self.changes_lost.saturating_add(state.join_losses_dropped);
            state.join_losses_dropped = 0;
        }
        if self.closed.is_none() {
            self.closed = state.closed;
        }
        drop(state);
        if self.closed.is_some() {
            // Closed: no retirement waits for a position any more. Each
            // held one becomes its change, as it is, and its handle goes to
            // the client's bin with the images left, so the hold keeps
            // change records alone; what waits goes to the queue as it has
            // room, and the images left follow by the same way in
            // (karyos#1419).
            for held in &mut self.held {
                let Held::Retiring(image, _) = held else {
                    continue;
                };
                let change = Self::change_of(image, false);
                let later = image.subscription.later_ends();
                if let Held::Retiring(image, _) =
                    core::mem::replace(held, Self::retirement(change, later))
                {
                    released.push(image.subscription);
                }
            }
            Self::advance(
                &mut self.changes,
                &mut self.held,
                self.max_changes,
                &mut self.changes_lost,
                &mut released,
            );
            for image in self.images.drain(..) {
                Self::change(
                    &mut self.changes,
                    &mut self.held,
                    self.max_changes,
                    &mut self.changes_lost,
                    &mut released,
                    &image,
                    false,
                );
                released.push(image.subscription);
            }
        }
        drop(released);
        if self.next >= self.images.len() {
            self.next = 0;
        }
    }

    /// At the start of each adoption: a retirement at the front of the
    /// hold that still waits for its position counts one more adoption
    /// (it goes without the position after [`ENDING_ADOPTIONS`]), and
    /// what can move goes to the queue, in order, while it has room: the
    /// room the application made by taking changes. Neither the queue
    /// nor the hold grows.
    fn settle_held(&mut self) {
        if let Some(Held::Retiring(image, waited)) = self.held.front_mut()
            && *waited < ENDING_ADOPTIONS
            && Self::unpositioned(image)
        {
            *waited += 1;
            return;
        }
        if self.held.is_empty() || self.changes.len() >= self.max_changes {
            return;
        }
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::advance(
            &mut self.changes,
            &mut self.held,
            self.max_changes,
            &mut self.changes_lost,
            &mut released,
        );
    }

    /// Polls the adopted images; adopts none. With `hold`, an image at a
    /// seal does not move to its successor.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    fn poll(
        &mut self,
        handler: &mut impl FnMut(&[u8], MessageInfo),
        limit: MessageLimit,
        hold: bool,
    ) -> Result<SubscriptionPoll, SubscriptionError> {
        self.poll_each(limit, |image, limit, registration| {
            // Each message names the image it came from (ADR-0089).
            let mut named = |bytes: &[u8], mut info: MessageInfo| {
                info.image = Some(registration);
                handler(bytes, info);
            };
            image
                .poll(&mut named, limit, hold)
                .map(|(summary, reported)| (summary, false, reported))
        })
    }

    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    fn poll_taking(
        &mut self,
        handler: &mut impl FnMut(&[u8], MessageInfo) -> bool,
        limit: MessageLimit,
    ) -> Result<SubscriptionPoll, SubscriptionError> {
        self.adopt();
        self.poll_each(limit, |image, limit, registration| {
            let mut declined = false;
            image
                .poll_taking(
                    |bytes: &[u8], mut info: MessageInfo| {
                        info.image = Some(registration);
                        let taken = handler(bytes, info);
                        declined = !taken;
                        taken
                    },
                    limit,
                )
                .map(|(summary, reported)| (summary, declined, reported))
        })
    }

    /// Polls the images in turn under one `limit`, each by `poll`, which
    /// also reports whether the handler declined a message: the poll then
    /// stops, and the next starts at that image, whose message waits.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the image's poll error by value, as ClientSubscription::poll does, so a failed poll reports its progress"
    )]
    fn poll_each(
        &mut self,
        limit: MessageLimit,
        mut poll: impl FnMut(
            &mut ImageReader<T>,
            MessageLimit,
            u64,
        ) -> Result<(PollSummary, bool, Reported), PollError>,
    ) -> Result<SubscriptionPoll, SubscriptionError> {
        // The callers adopt first, or not (`poll_adopted`).
        if let Some(error) = self.closed {
            return Err(SubscriptionError::Closed(error));
        }
        let mut result = SubscriptionPoll::default();
        let count = self.images.len();
        let start = self.next;
        for offset in 0..count {
            // Deliveries never exceed the limit.
            let Some(remaining) = limit.get().checked_sub(result.delivered) else {
                break;
            };
            if remaining == 0 {
                break;
            }
            let Some(index) = start
                .checked_add(offset)
                .and_then(|index| index.checked_rem(count))
            else {
                break;
            };
            let Some(Image {
                id,
                session_id,
                lane,
                registration,
                subscription: image,
            }) = self.images.get_mut(index)
            else {
                break;
            };
            self.next = index
                .checked_add(1)
                .and_then(|next| next.checked_rem(count))
                .unwrap_or(0);
            match poll(image, MessageLimit::new(remaining), *registration) {
                Ok((summary, declined, reported)) => {
                    // Within the limit, a u32.
                    if let Some(delivered) = result.delivered.checked_add(summary.delivered) {
                        result.delivered = delivered;
                    }
                    result.stopped_at_seal |= summary.stopped_at_seal;
                    // What an image reports once ends the poll: the next
                    // image's report is then a later poll's, and none is
                    // dropped. An end every later poll reports again does
                    // not, and gives way to a report made once.
                    let once = stopped(&summary) && !reported.again;
                    if once || (result.stopped.is_none() && stopped(&summary)) {
                        result.stopped = Some(ImageStop {
                            session_id: Some(*session_id),
                            // The lane that stopped, of an image read on
                            // every lane; otherwise the image's.
                            lane: Some(reported.lane.unwrap_or(*lane)),
                            image: Some(*registration),
                            image_id: Some(*id),
                            fallen_back: None,
                            summary,
                        });
                    }
                    if declined {
                        // The declined message is this image's next.
                        self.next = index;
                        break;
                    }
                    if once {
                        break;
                    }
                }
                Err(error) => {
                    return Err(SubscriptionError::Poll {
                        session_id: Some(*session_id),
                        image: Some(*registration),
                        delivered: result
                            .delivered
                            .checked_add(error.summary.delivered)
                            .unwrap_or(result.delivered),
                        error,
                    });
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use karyos_sys::frame::Lane;

    /// Plan 166: the attach timeout is the control call timeout unless set
    /// apart, set before or after it, and a zero one is refused as a zero
    /// timeout is.
    #[test]
    fn the_attach_timeout_defaults_to_the_timeout() {
        let fast = Duration::from_millis(50);
        let context = Context::builder().timeout(fast).build().unwrap();
        assert_eq!(context.attach_timeout(), fast);
        for context in [
            Context::builder()
                .timeout(fast)
                .attach_timeout(DEFAULT_TIMEOUT),
            Context::builder()
                .attach_timeout(DEFAULT_TIMEOUT)
                .timeout(fast),
        ] {
            let context = context.build().unwrap();
            assert_eq!(
                (context.timeout(), context.attach_timeout()),
                (fast, DEFAULT_TIMEOUT)
            );
        }
        // Equal contexts compare equal, however they were built.
        assert_eq!(
            Context::builder().timeout(fast).build().unwrap(),
            Context::builder()
                .timeout(fast)
                .attach_timeout(fast)
                .build()
                .unwrap()
        );
        assert!(matches!(
            Context::builder().attach_timeout(Duration::ZERO).build(),
            Err(ClientError::InvalidContext { .. })
        ));
        // An image bound whose changes fit but whose bin of released
        // handles, five times as many, does not (karyos#1431).
        assert!(matches!(
            Context::builder().max_images(usize::MAX / 4).build(),
            Err(ClientError::InvalidContext {
                reason: "too many images to keep room for the handles they release"
            })
        ));
        assert!(
            Context::builder()
                .max_images(usize::MAX / 5)
                .build()
                .is_ok()
        );
    }

    /// `YieldThenSleep` yields for 64 consecutive idle waits and sleeps
    /// 1 ms from the 65th, as the driver's agents do (ADR-0066); the other
    /// strategies ignore the count. It is the context's default.
    #[test]
    fn yield_then_sleep_yields_64_times_then_sleeps() {
        assert_eq!(
            Context::builder().build().unwrap().idle_strategy(),
            IdleStrategy::YieldThenSleep
        );
        let strategy = IdleStrategy::YieldThenSleep;
        for idle in 0..64 {
            assert_eq!(strategy.pause(idle), Pause::Yield, "{idle}");
        }
        for idle in [64, 65, u32::MAX] {
            assert_eq!(
                strategy.pause(idle),
                Pause::Sleep(Duration::from_millis(1)),
                "{idle}"
            );
        }
        for idle in [0, 64, u32::MAX] {
            assert_eq!(IdleStrategy::BusySpin.pause(idle), Pause::Spin);
            assert_eq!(IdleStrategy::Yield.pause(idle), Pause::Yield);
            let period = Duration::from_micros(5);
            assert_eq!(
                IdleStrategy::Sleep(period).pause(idle),
                Pause::Sleep(period)
            );
        }
    }
    use karyos_sys::log_buffer::{LogBuffer, LogBufferConfig, Role};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;
    use karyos_sys::term_bytes::HeapTerms;

    /// An image of attach id `id`, session `session`, over its own log.
    fn image(id: u64, session: i32) -> Image<karyos_sys::term_bytes::HeapTerms> {
        sealed_image(id, session, None)
    }

    /// [`image`], its log sealed for `seal`'s reason when given, as the
    /// driver seals a retiring image's, and its seal positioned.
    fn sealed_image(
        id: u64,
        session: i32,
        seal: Option<karyos_sys::log_buffer::SealReason>,
    ) -> Image<karyos_sys::term_bytes::HeapTerms> {
        Image {
            id,
            registration: id,
            session_id: session,
            lane: Lane::ZERO,
            subscription: ImageReader::First(sealed_lane(session, Lane::ZERO, seal)),
        }
    }

    /// A subscription of `lane` of session `session` over its own log,
    /// sealed for `seal`'s reason when given, and its seal positioned.
    fn sealed_lane(
        session: i32,
        lane: Lane,
        seal: Option<karyos_sys::log_buffer::SealReason>,
    ) -> ClientSubscription<karyos_sys::term_bytes::HeapTerms> {
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane,
                session_id: session,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        if let Some(reason) = seal {
            conductor.seal_with_reason(reason).unwrap();
            let _ = conductor.duty_cycle().unwrap();
        }
        subscription
    }

    /// An image of attach id `id` read on every lane
    /// ([`SubscriptionLanes::Every`]): one lane per entry of `seals`, each
    /// over its own log, sealed as [`sealed_lane`] seals it.
    fn every_lane_image(
        id: u64,
        session: i32,
        seals: &[Option<karyos_sys::log_buffer::SealReason>],
    ) -> Image<karyos_sys::term_bytes::HeapTerms> {
        let lanes: Vec<_> = (0u8..)
            .zip(seals)
            .map(|(lane, seal)| {
                let lane = Lane::try_new(lane).unwrap();
                (lane, sealed_lane(session, lane, *seal))
            })
            .collect();
        let profile = crate::aggregate::image_profile(&lanes).unwrap();
        let reader = AggregateSubscription::of_image(profile, lanes).unwrap();
        Image {
            id,
            registration: id,
            session_id: session,
            lane: Lane::ZERO,
            subscription: ImageReader::Every(Box::new(reader)),
        }
    }

    /// What `images` has queued: each change's image, whether it is
    /// attached, its lane and its end.
    fn queued(images: &Images<HeapTerms>) -> Vec<(u64, bool, u8, Option<ImageEnd>)> {
        images
            .changes
            .iter()
            .map(|change| {
                (
                    change.image_id,
                    change.available,
                    change.lane.get(),
                    change.end,
                )
            })
            .collect()
    }

    /// karyos#1433: the retirement of an image read on every lane is the
    /// one change that names lane 0 when every lane ended at a clean end
    /// of stream, and when no lane is sealed; otherwise one change per
    /// lane follows it, in lane order, each naming its lane and carrying
    /// that lane's end, so no lane's abnormal end is silent.
    #[test]
    fn a_retirement_of_every_lane_reports_each_lanes_end() {
        use karyos_sys::log_buffer::SealReason;
        let clean = Some(SealReason::EndOfStream);
        let (mut network, inbox) = network();
        let Kind::Images(images) = &mut network.kind else {
            unreachable!("a network subscription")
        };
        images
            .images
            .push(every_lane_image(1, 1, &[clean, clean, clean]));
        images.images.push(every_lane_image(
            2,
            2,
            &[clean, Some(SealReason::ImageRetired), clean],
        ));
        images.images.push(every_lane_image(3, 3, &[None, None]));
        inbox.update(|state| state.retired.push(1));
        images.adopt();
        inbox.update(|state| state.retired.push(2));
        images.adopt();
        inbox.update(|state| state.retired.push(3));
        images.adopt();
        // No publisher ever took the logs, so each seal positions at 0.
        let end = |reason| Some(ImageEnd::new(reason, Some(0)));
        assert_eq!(
            queued(images),
            [
                (1, false, 0, end(SealReason::EndOfStream)),
                (2, false, 0, end(SealReason::EndOfStream)),
                (2, false, 1, end(SealReason::ImageRetired)),
                (2, false, 2, end(SealReason::EndOfStream)),
                (3, false, 0, None),
            ]
        );
        assert!(images.held.is_empty());
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1433: a retirement reported lane by lane enters the queue
    /// whole. While the queue has no room for every change of it, it
    /// waits in the hold, and none of its changes is queued or lost.
    #[test]
    fn a_retirement_of_every_lane_enters_the_queue_whole() {
        use karyos_sys::log_buffer::SealReason;
        let retired = Some(SealReason::ImageRetired);
        let (mut network, inbox) = network();
        let Kind::Images(images) = &mut network.kind else {
            unreachable!("a network subscription")
        };
        // The queue's bound is 6 changes.
        assert_eq!(images.max_changes, 6);
        for id in [2, 3, 4] {
            images.images.push(image(id, 2));
            inbox.update(|state| state.retired.push(id));
            images.adopt();
        }
        assert_eq!(images.changes.len(), 3);
        images.images.push(every_lane_image(
            1,
            1,
            &[Some(SealReason::EndOfStream), retired, retired, retired],
        ));
        inbox.update(|state| state.retired.push(1));
        images.adopt();
        // Four changes do not fit after three: the retirement waits.
        assert_eq!(images.changes.len(), 3);
        assert!(
            matches!(images.held.front(), Some(Held::Retired(change, _)) if change.image_id == 1)
        );
        // One change taken: the four fit, and go together, in lane order.
        let _ = images.changes.pop_front();
        images.adopt();
        assert!(images.held.is_empty());
        let end = |reason| Some(ImageEnd::new(reason, Some(0)));
        assert_eq!(
            queued(images).get(2..),
            Some(
                &[
                    (1, false, 0, end(SealReason::EndOfStream)),
                    (1, false, 1, end(SealReason::ImageRetired)),
                    (1, false, 2, end(SealReason::ImageRetired)),
                    (1, false, 3, end(SealReason::ImageRetired)),
                ][..]
            )
        );
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1433: the bounds are sized per lane for a subscription of
    /// every lane. With one image allowed, its arrival, a join loss of
    /// each of its four lanes and its retirement reported lane by lane are
    /// nine changes waiting at once: the inbox keeps the four losses and
    /// the queue the nine changes, where a subscription of the first lane
    /// has room for one loss and three changes.
    #[test]
    fn the_bounds_of_every_lane_hold_each_lanes_changes() {
        use karyos_sys::log_buffer::SealReason;
        let every = Reads::Every { named: None };
        assert_eq!(
            (Reads::First.max_changes(1), Reads::First.join_losses(1)),
            (Some(3), 1)
        );
        assert_eq!((every.max_changes(1), every.join_losses(1)), (Some(12), 4));
        assert_eq!(every.max_changes(usize::MAX), None);
        let (max_changes, losses) = (every.max_changes(1).unwrap(), every.join_losses(1));
        let inbox = Arc::new(Inbox::with_losses(1, losses));
        let mut network = Subscription {
            kind: Kind::Images(Images {
                registration: 1,
                bound: None,
                inbox: Arc::clone(&inbox),
                released: Arc::new(Mutex::new(Vec::with_capacity(bin_reserve(1)))),
                images: Vec::with_capacity(1),
                next: 0,
                closed: None,
                changes: std::collections::VecDeque::with_capacity(max_changes),
                max_changes,
                changes_lost: 0,
                held: std::collections::VecDeque::with_capacity(max_changes),
            }),
        };
        let retired = Some(SealReason::ImageRetired);
        inbox.update(|state| {
            assert!(state.join_losses.capacity() >= losses);
            state.arrived.push(every_lane_image(1, 1, &[retired; 4]));
            for lane in 0..4 {
                state.join_losses.push(PendingLoss {
                    id: 1,
                    session_id: 1,
                    registration: 1,
                    lane: Lane::try_new(lane).unwrap(),
                    loss: JoinLoss::new(0, 64),
                });
            }
        });
        let images = images_of(&mut network);
        images.adopt();
        inbox.update(|state| state.retired.push(1));
        images.adopt();
        let changes: Vec<ImageChange> = images.changes.iter().copied().collect();
        let lanes = |keep: fn(&ImageChange) -> bool| -> Vec<u8> {
            changes
                .iter()
                .filter(|change| keep(change))
                .map(|change| change.lane.get())
                .collect()
        };
        assert_eq!(lanes(|change| change.join_loss.is_some()), [0, 1, 2, 3]);
        assert_eq!(
            lanes(|change| !change.available && change.join_loss.is_none()),
            [0, 1, 2, 3]
        );
        assert_eq!(changes.len(), 9, "{changes:?}");
        assert_eq!((images.changes_lost, images.held.len()), (0, 0));
        inbox.update(|state| assert_eq!(state.join_losses_dropped, 0));
    }

    /// karyos#1433: a poll ends at the first image that reports what it
    /// reports once, so the next image's report is the next poll's. Two
    /// images read on every lane, one lane of each ended: each poll
    /// reports one end, with its image and its lane, and none is dropped.
    #[test]
    fn a_poll_ends_at_the_first_image_that_reports_once() {
        use karyos_sys::log_buffer::SealReason;
        let retired = Some(SealReason::ImageRetired);
        let (mut network, _inbox) = network();
        let images = images_of(&mut network);
        images
            .images
            .push(every_lane_image(1, 1, &[None, retired, None, None]));
        images
            .images
            .push(every_lane_image(2, 2, &[None, None, retired, None]));
        let mut stops = Vec::new();
        for _ in 0..4 {
            let poll = network
                .poll_adopted(|_, _| {}, MessageLimit::new(8))
                .unwrap();
            stops.push(
                poll.stopped
                    .map(|stop| (stop.image, stop.lane.map(Lane::get))),
            );
        }
        assert_eq!(
            stops,
            [
                Some((Some(1), Some(1))),
                Some((Some(2), Some(2))),
                None,
                None
            ]
        );
    }

    /// karyos#1433: an image's end that every later poll reports again
    /// does not end the poll, and gives way to what an image after it
    /// reports once; the polls after that one report it again.
    #[test]
    fn an_end_reported_again_gives_way_to_a_report_made_once() {
        use karyos_sys::log_buffer::SealReason;
        let retired = Some(SealReason::ImageRetired);
        let (mut network, _inbox) = network();
        let images = images_of(&mut network);
        images.images.push(sealed_image(1, 1, retired));
        images
            .images
            .push(every_lane_image(2, 2, &[None, retired, None, None]));
        let mut stop = || {
            network
                .poll_adopted(|_, _| {}, MessageLimit::new(8))
                .unwrap()
                .stopped
                .map(|stop| (stop.image, stop.lane.map(Lane::get)))
        };
        assert_eq!(stop(), Some((Some(2), Some(1))));
        assert_eq!(stop(), Some((Some(1), Some(0))));
        assert_eq!(stop(), Some((Some(1), Some(0))));
    }

    /// A subscription of every lane of one `karyos:ipc` stream of session
    /// `session`: one lane per entry of `seals`, as [`every_lane_image`]
    /// makes them.
    fn every_lane_stream(
        session: i32,
        seals: &[Option<karyos_sys::log_buffer::SealReason>],
    ) -> Subscription<HeapTerms> {
        let lanes: Vec<_> = (0u8..)
            .zip(seals)
            .map(|(lane, seal)| {
                let lane = Lane::try_new(lane).unwrap();
                (lane, sealed_lane(session, lane, *seal))
            })
            .collect();
        let profile = crate::aggregate::image_profile(&lanes).unwrap();
        let reader = AggregateSubscription::of_stream(profile, lanes).unwrap();
        Subscription {
            kind: Kind::Lanes(Box::new(Lanes::new(reader))),
        }
    }

    /// karyos#1433: a lane that fails fails the poll of the subscription
    /// of every lane with its error, which names the lane, on that poll
    /// and on each later one. Lane 1 holds a frame above every charge of
    /// its profile, which a poll of that lane alone reports as a corrupt
    /// term. Lane 0 ends at its seal in the poll in which lane 1 fails:
    /// the error's summary says nothing of that end, which its caller
    /// would read as the failed lane's.
    #[test]
    fn a_failed_lane_fails_the_poll_and_the_error_names_it() {
        use karyos_protocol::lanes::drr::DrrConfig;
        use karyos_sys::log_buffer::{AppendOptions, AppendOutcome};
        let one = Lane::try_new(1).unwrap();
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: one,
                session_id: 2,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor = buffer.conductor_owned().unwrap();
        let failing = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        assert!(matches!(
            publication
                .append(&[7; 1000], AppendOptions::default())
                .unwrap(),
            AppendOutcome::Appended { .. }
        ));
        let ended = Some(karyos_sys::log_buffer::SealReason::EndOfStream);
        let lanes = vec![
            (Lane::ZERO, sealed_lane(2, Lane::ZERO, ended)),
            (one, failing),
        ];
        let profile = DrrConfig::new(&[256, 256], 256).unwrap();
        let mut reader = AggregateSubscription::of_stream(profile, lanes).unwrap();
        for _ in 0..2 {
            let Err(error) = ImageReader::<HeapTerms>::poll_lanes(
                &mut reader,
                |_, _| true,
                MessageLimit::new(8),
                false,
            ) else {
                panic!("a poll over a failed lane did not fail");
            };
            assert_eq!(error.lane, Some(one));
            assert_eq!(error.summary, PollSummary::default());
            assert!(matches!(
                error.cause,
                ClientError::Sys(karyos_sys::SysError::CorruptTerm { .. })
            ));
        }
        assert_eq!(
            PollError::new(PollSummary::default(), ClientError::Unknown).lane,
            None
        );
    }

    /// karyos#1433, all or nothing per image against a retirement while
    /// its lanes are attached. The URI names no lane count, so the client
    /// asks for lane after lane until the driver refuses one as an unknown
    /// registration, which it also answers for an image that retired. The
    /// test plays the driver: it grants lane 0, then either retires the
    /// image and refuses lane 1 (in the driver's order: `ImageUnavailable`
    /// first), or only refuses lane 1 (the image has one lane). A retired
    /// image is never handed over, not even for the length of one service:
    /// its subscription is told nothing, its slot is freed and the lane
    /// attached is released. The image of one lane is handed over whole.
    ///
    /// With `loss`, lane 0's attach reported a join loss before the image
    /// retired. The loss waits for the image's arrival, which never
    /// comes: it leaves the inbox with the slot, counted as a lost
    /// change, and holds no place in the inbox's bounded list.
    #[test]
    fn an_image_that_retires_while_its_lanes_are_attached_is_never_handed_over() {
        use crate::link::{
            Capability, ClientLink, HandOverEntry, Lease, LeaseEnd, Owner, StreamLeases,
        };
        use karyos_protocol::cnc::{MAX_EVENT_LENGTH, MAX_RESPONSE_LENGTH, RequestId, Response};
        // The last case is an attach given up: lane 1 is refused for a
        // reason that is not "no such lane", after lane 0 reported a join
        // loss.
        for (retires, loss, code) in [
            (true, false, ErrorCode::UnknownRegistration),
            (true, true, ErrorCode::UnknownRegistration),
            (false, false, ErrorCode::UnknownRegistration),
            (false, true, ErrorCode::ResourcesUnavailable),
        ] {
            let given_up = code != ErrorCode::UnknownRegistration;
            let mut transmitter = karyos_sys::broadcast::broadcast(4096).unwrap();
            let (producer, _consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
            let link = Arc::new(ClientLink::new());
            let conductor = ClientConductor::new(
                Owner {
                    driver: 1,
                    client: 1,
                },
                producer,
                transmitter.receiver(),
                Arc::clone(&link),
                4,
            );
            let mut client = Client::with_conductor(conductor, Context::builder().build().unwrap());
            macro_rules! transmit {
                ($message:expr, $max:expr) => {{
                    let message = $message;
                    let mut payload = [0u8; $max];
                    let length = message.encode(&mut payload).unwrap();
                    let _ = transmitter
                        .transmit(message.type_id(), &payload[..length])
                        .unwrap();
                }};
            }
            let (mut subscription, inbox) = network();
            let stream = StreamKey {
                stream_id: 2,
                session_id: 2,
            };
            let image = 21;
            let first = client
                .connection
                .add_image_subscription(stream, image, 1, Lane::ZERO, SubscriberRole::Required)
                .unwrap();
            client.networks.push(Network {
                registration: 1,
                inbox: Arc::downgrade(&inbox),
                released: Arc::clone(&images_of(&mut subscription).released),
                slots: vec![Slot {
                    id: first,
                    image,
                    session_id: 2,
                    attached: false,
                }],
                closed: false,
                role: SubscriberRole::Required,
                rejoin: RejoinPolicy::default(),
                reads: Reads::Every { named: None },
                building: Vec::new(),
            });
            client.attaches.push(Attach {
                sequence: first,
                registration: 1,
                cancelled: false,
                image: first,
                lane: Lane::ZERO,
                stream,
            });
            // The driver grants lane 0.
            let buffer = Arc::new(
                LogBuffer::new(LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 2,
                    max_subscribers: 2,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 2,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                })
                .unwrap(),
            );
            let mut log = buffer.conductor_owned().unwrap();
            let leases = Arc::new(StreamLeases::default());
            link.hold(HandOverEntry {
                key: 5,
                capability: Capability::Subscription(log.subscribe(Role::Required).unwrap()),
                lease: Lease::acquire(&leases, &Arc::new(LeaseEnd::default())),
                generation: None,
                publication: None,
            });
            transmit!(
                Response::SubscriptionReady {
                    request: RequestId {
                        client: 1,
                        sequence: first,
                    },
                    registration: 31,
                    key: 5,
                },
                MAX_RESPONSE_LENGTH
            );
            let _ = client.service(None);
            assert_eq!(leases.live(), 1, "lane 0 is attached");
            assert_eq!(client.networks[0].building.len(), 1);
            assert!(!inbox.changed.load(Ordering::Acquire));
            // The client asked for lane 1.
            let second = client
                .attaches
                .iter()
                .find(|attach| attach.lane != Lane::ZERO)
                .map(|attach| attach.sequence)
                .expect("lane 1 is asked for");
            if loss {
                transmit!(
                    Event::ImageJoinLoss {
                        parent: 1,
                        image,
                        lane: Lane::ZERO,
                        from: 0,
                        to: 64,
                    },
                    MAX_EVENT_LENGTH
                );
                let _ = client.service(None);
                assert_eq!(inbox.state.lock().unwrap().join_losses.len(), 1);
            }
            if retires {
                transmit!(
                    Event::ImageUnavailable {
                        stream,
                        registration: 1,
                        image,
                    },
                    MAX_EVENT_LENGTH
                );
            }
            transmit!(
                Response::Error {
                    request: RequestId {
                        client: 1,
                        sequence: second,
                    },
                    code,
                    detail: 1,
                },
                MAX_RESPONSE_LENGTH
            );
            // One service takes both, the refusal first, as it takes
            // every completion before any event.
            let _ = client.service(None);
            let arrived = inbox.state.lock().unwrap().arrived.len();
            assert!(client.networks[0].building.is_empty());
            assert!(client.attaches.is_empty());
            if given_up {
                assert_eq!(inbox.refused(), 1, "the attach counts as refused");
            }
            if retires || given_up {
                assert_eq!(arrived, 0, "a subset of its lanes was handed over");
                if loss {
                    let state = inbox.state.lock().unwrap();
                    assert!(
                        state.join_losses.is_empty(),
                        "the loss outlived its image's slot"
                    );
                    assert_eq!(state.join_losses_dropped, 1);
                    drop(state);
                    // The subscription counts it and reports no change.
                    let mut changes = 0;
                    subscription.image_changes(&mut |_| changes += 1);
                    assert_eq!(changes, 0);
                    assert_eq!(subscription.image_changes_lost(), 1);
                } else {
                    assert!(
                        !inbox.changed.load(Ordering::Acquire),
                        "its subscription was told of the image"
                    );
                }
                assert!(client.networks[0].slots.is_empty());
                assert_eq!(client.pending_releases(), 0);
                assert_eq!(client.subscription_releases_failed(), 0);
                assert_eq!(leases.live(), 0, "the lane attached was not released");
            } else {
                assert_eq!(arrived, 1);
                assert!(client.networks[0].slots[0].attached);
                assert_eq!(leases.live(), 1);
                assert_eq!(client.bins.len(), 1);
            }
            drop(subscription);
        }
    }

    /// karyos#1433: a replay target's lock is made with the target. An
    /// Archive's client makes the first `subscribe` inside the poll of a
    /// subscription, at a rejoin, and the standard library's mutex
    /// allocates at its first lock on macOS: the first `subscribe`, which
    /// asks for the target and returns nothing yet, neither allocates nor
    /// frees.
    #[test]
    fn a_replay_targets_first_subscribe_allocates_nothing() {
        let transmitter = karyos_sys::broadcast::broadcast(4096).unwrap();
        let (producer, _consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
        let conductor = ClientConductor::new(
            crate::link::Owner {
                driver: 1,
                client: 1,
            },
            producer,
            transmitter.receiver(),
            Arc::new(crate::link::ClientLink::new()),
            4,
        );
        let mut client = Client::with_conductor(conductor, Context::builder().build().unwrap());
        let mut targets = client.replay_targets();
        let (granted, operations) =
            karyos_sys::alloc_count::count(|| targets.subscribe(2, 3).is_some());
        assert!(!granted, "nothing is granted before the client's poll");
        assert_eq!(operations, 0, "the target's first lock allocated");
    }

    /// karyos#1433: an image that arrived and retires before its
    /// subscription took it was never reported attached, so the join loss
    /// queued for it goes with it, counted as a lost change. Another
    /// image's loss stays.
    #[test]
    fn an_image_retired_before_it_was_taken_takes_its_join_loss_with_it() {
        let inbox: Inbox<HeapTerms> = Inbox::new(2);
        inbox.update(|state| {
            state.arrived.push(image(7, 2));
            for id in [7, 8] {
                state.join_losses.push(PendingLoss {
                    id,
                    session_id: 2,
                    registration: id,
                    lane: Lane::ZERO,
                    loss: JoinLoss { from: 0, to: 64 },
                });
            }
        });
        assert!(
            inbox.retire(7).is_some(),
            "never taken: the client releases it"
        );
        let state = inbox.state.lock().unwrap();
        let left: Vec<u64> = state.join_losses.iter().map(|pending| pending.id).collect();
        assert_eq!(left, [8]);
        assert_eq!(state.join_losses_dropped, 1);
    }

    /// karyos#1433: the refusal of a lane past the last does not hand the
    /// image over by itself: between it and the events of the same
    /// service, which may hold the image's retirement, the subscription
    /// has nothing to adopt. What `attached` does with the refusal, apart
    /// from the service around it.
    #[test]
    fn a_refusal_past_the_last_lane_hands_nothing_over_before_the_events() {
        let transmitter = karyos_sys::broadcast::broadcast(4096).unwrap();
        let (producer, _consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
        let conductor = ClientConductor::new(
            crate::link::Owner {
                driver: 1,
                client: 1,
            },
            producer,
            transmitter.receiver(),
            Arc::new(crate::link::ClientLink::new()),
            4,
        );
        let mut client = Client::with_conductor(conductor, Context::builder().build().unwrap());
        let (mut subscription, inbox) = network();
        let stream = StreamKey {
            stream_id: 2,
            session_id: 2,
        };
        let one = Lane::try_new(1).unwrap();
        client.networks.push(Network {
            registration: 1,
            inbox: Arc::downgrade(&inbox),
            released: Arc::clone(&images_of(&mut subscription).released),
            slots: vec![Slot {
                id: 8,
                image: 21,
                session_id: 2,
                attached: false,
            }],
            closed: false,
            role: SubscriberRole::Required,
            rejoin: RejoinPolicy::default(),
            reads: Reads::Every { named: None },
            building: vec![Building {
                id: 8,
                lanes: vec![(Lane::ZERO, sealed_lane(2, Lane::ZERO, None))],
                complete: false,
            }],
        });
        client.attaches.push(Attach {
            sequence: 9,
            registration: 1,
            cancelled: false,
            image: 8,
            lane: one,
            stream,
        });
        client.attached(Completion {
            sequence: 9,
            outcome: Outcome::Refused {
                code: ErrorCode::UnknownRegistration,
                detail: 1,
            },
        });
        assert!(inbox.state.lock().unwrap().arrived.is_empty());
        assert!(!inbox.changed.load(Ordering::Acquire));
        assert!(client.networks[0].building[0].complete);
        assert!(!client.networks[0].slots[0].attached);
        // With no retirement among the events, it is handed over whole.
        client.hand_over_complete();
        assert_eq!(inbox.state.lock().unwrap().arrived.len(), 1);
        assert!(client.networks[0].building.is_empty());
        assert!(client.networks[0].slots[0].attached);
        drop(subscription);
    }

    /// karyos#1433: a subscription of every lane of a `karyos:ipc` stream
    /// reports a lane's end with its lane, one end per poll, and as an
    /// image change of image 0 that names the lane. Three lanes ended
    /// before the first poll and none is dropped; the lane still open
    /// keeps the subscription open, so the polls after them report
    /// nothing.
    #[test]
    fn a_stream_of_every_lane_reports_each_lanes_end_with_its_lane() {
        use karyos_sys::log_buffer::SealReason;
        let removed = Some(SealReason::StreamRemoved);
        let mut reading = every_lane_stream(5, &[removed, None, removed, removed]);
        let mut stops = Vec::new();
        for _ in 0..5 {
            let poll = reading.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
            stops.push(poll.stopped.map(|stop| {
                assert_eq!((stop.session_id, stop.image), (None, None));
                assert_eq!(stop.summary.close_reason, Some(SealReason::StreamRemoved));
                stop.lane.map(Lane::get)
            }));
        }
        assert_eq!(
            stops,
            [Some(Some(0)), Some(Some(2)), Some(Some(3)), None, None]
        );
        let mut ends = Vec::new();
        while let Some(change) = reading.next_image_change() {
            assert_eq!(
                (change.image_id, change.session_id, change.available),
                (0, 5, false)
            );
            assert!(change.registration.is_none() && change.join_loss.is_none());
            assert_eq!(
                change.end,
                Some(ImageEnd::new(SealReason::StreamRemoved, Some(0)))
            );
            ends.push(change.lane.get());
        }
        assert_eq!(ends, [0, 2, 3]);
        assert_eq!(
            (reading.image_count(), reading.image_changes_lost()),
            (1, 0)
        );
    }

    /// karyos#1433: once every lane has ended the subscription is over.
    /// The poll in which the last lane ends still names that lane; each
    /// poll after it reports the end of lane 0 with no lane, as the poll
    /// of a subscription of one lane reports its stream's end, and adds
    /// no change.
    #[test]
    fn a_stream_of_every_lane_ends_once_every_lane_has_ended() {
        use karyos_sys::log_buffer::SealReason;
        let mut reading = every_lane_stream(
            5,
            &[
                Some(SealReason::StreamRemoved),
                Some(SealReason::EndOfStream),
            ],
        );
        let stop = |reading: &mut Subscription<HeapTerms>| {
            let stop = reading
                .poll(|_, _| {}, MessageLimit::new(8))
                .unwrap()
                .stopped
                .unwrap();
            (stop.lane.map(Lane::get), stop.summary.close_reason)
        };
        assert_eq!(
            stop(&mut reading),
            (Some(0), Some(SealReason::StreamRemoved))
        );
        assert_eq!(stop(&mut reading), (Some(1), Some(SealReason::EndOfStream)));
        for _ in 0..3 {
            assert_eq!(stop(&mut reading), (None, Some(SealReason::StreamRemoved)));
        }
        let lanes: Vec<u8> = core::iter::from_fn(|| reading.next_image_change())
            .map(|change| change.lane.get())
            .collect();
        assert_eq!(lanes, [0, 1]);
    }

    /// karyos#1433: a subscription of every lane cannot recover an overrun
    /// from a replay, which serves one lane: `rejoin_with` refuses it and
    /// hands it back, still reading.
    #[test]
    fn a_stream_of_every_lane_is_not_rejoinable() {
        let reading = every_lane_stream(5, &[None, None]);
        let refused = reading
            .rejoin_with(
                Box::new(Never),
                crate::subscription::Secondary::RejoinAtHead,
            )
            .err()
            .unwrap();
        assert!(
            matches!(refused.error, ClientError::InvalidOptions { .. }),
            "{:?}",
            refused.error
        );
        let mut reading = refused.subscription;
        let poll = reading.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(poll.stopped.is_none());
    }

    /// karyos#1067 (Codex review of #1164): a retirement whose clean end is
    /// sealed but not positioned yet is held, and a change after it, the
    /// replacement's arrival, waits behind it; once the seal is positioned
    /// both are queued in order, the retirement carrying its position.
    #[test]
    fn a_held_retirement_keeps_its_place_in_the_changes() {
        use karyos_sys::log_buffer::SealReason;
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        // Sealed, not positioned: the position comes at the next duty.
        conductor.seal_with_reason(SealReason::EndOfStream).unwrap();
        let (mut network, inbox) = network();
        let Kind::Images(images) = &mut network.kind else {
            unreachable!("a network subscription")
        };
        images.images.push(Image {
            id: 1,
            registration: 1,
            session_id: 1,
            lane: Lane::ZERO,
            subscription: ImageReader::First(subscription),
        });
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images.adopt();
        assert!(images.changes.is_empty(), "{:?}", images.changes);
        assert_eq!(images.held.len(), 2);
        let _ = conductor.duty_cycle().unwrap();
        images.adopt();
        let retired = images.changes.pop_front().unwrap();
        assert_eq!((retired.image_id, retired.available), (1, false));
        let end = retired.end.unwrap();
        assert_eq!(end.reason, SealReason::EndOfStream);
        assert!(end.position.is_some(), "{end:?}");
        let arrived = images.changes.pop_front().unwrap();
        assert_eq!((arrived.image_id, arrived.available), (2, true));
        assert!(images.held.is_empty());
    }

    /// An image whose log is sealed for a clean end and not positioned
    /// yet, as the driver leaves a retiring image's until its next duty,
    /// and what positions it.
    fn unpositioned(id: u64) -> (Image<HeapTerms>, Box<dyn FnMut()>) {
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        conductor
            .seal_with_reason(karyos_sys::log_buffer::SealReason::EndOfStream)
            .unwrap();
        let image = Image {
            id,
            registration: id,
            session_id: 1,
            lane: Lane::ZERO,
            subscription: ImageReader::First(subscription),
        };
        let position = move || {
            let _ = conductor.duty_cycle().unwrap();
        };
        (image, Box::new(position))
    }

    /// What is still to come, oldest first: the queue, then the hold.
    fn to_come(images: &Images<HeapTerms>) -> Vec<(u64, bool)> {
        images
            .changes
            .iter()
            .map(|change| (change.image_id, change.available))
            .chain(images.held.iter().map(|held| match held {
                Held::Change(change) | Held::Retired(change, _) => {
                    (change.image_id, change.available)
                }
                Held::Retiring(image, _) => (image.id, false),
            }))
            .collect()
    }

    /// What holds after every adoption (karyos#1419): what is still to
    /// come, the queue and then the hold, is what `happened` after the
    /// `gone` changes already taken or dropped, so none overtook another;
    /// neither the queue nor the hold is past its bound; and the hold's
    /// front is an entry that could move only while the queue is full.
    #[track_caller]
    fn in_order(images: &Images<HeapTerms>, happened: &[(u64, bool)], gone: usize) {
        let bound = images.max_changes.min(images.held.capacity());
        assert!(images.held.len() <= bound, "{}", images.held.len());
        assert!(images.changes.len() <= images.max_changes);
        if images.held.front().is_some_and(Images::moves) {
            assert_eq!(
                images.changes.len(),
                images.max_changes,
                "what could move waits beside room"
            );
        }
        assert_eq!(to_come(images), happened[gone..]);
    }

    /// The images of a network subscription.
    fn images_of(network: &mut Subscription<HeapTerms>) -> &mut Images<HeapTerms> {
        let Kind::Images(images) = &mut network.kind else {
            unreachable!("a network subscription")
        };
        images
    }

    /// One more image arrives and is adopted.
    fn arrive(
        images: &mut Images<HeapTerms>,
        inbox: &Inbox<HeapTerms>,
        happened: &mut Vec<(u64, bool)>,
        id: u64,
    ) {
        inbox.update(|state| state.arrived.push(image(id, 2)));
        images.adopt();
        happened.push((id, true));
    }

    /// Takes every change in the queue; how many.
    fn take_all(images: &mut Images<HeapTerms>) -> usize {
        let mut taken = 0;
        while images.changes.pop_front().is_some() {
            taken += 1;
        }
        taken
    }

    /// What [`one_short`] gives: a network subscription, its inbox and
    /// what happened so far.
    type Short = (
        Subscription<HeapTerms>,
        Arc<Inbox<HeapTerms>>,
        Vec<(u64, bool)>,
    );

    /// A network subscription whose hold is one short of its bound, with
    /// an empty queue: the retirement of image 1, sealed and not
    /// positioned, and behind it the arrivals of `two` and of images 3, 4
    /// and 5.
    fn one_short(two: Image<HeapTerms>) -> Short {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        images.images.push(unpositioned(1).0);
        let mut happened = vec![(1, false), (two.id, true)];
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(two);
        });
        images.adopt();
        in_order(images, &happened, 0);
        for id in 3..=5 {
            arrive(images, &inbox, &mut happened, id);
            in_order(images, &happened, 0);
        }
        assert!(images.changes.is_empty(), "{:?}", images.changes);
        assert_eq!(images.held.len(), 5);
        (network, inbox, happened)
    }

    /// The end of the change at the front of the queue: (image, its
    /// position is known).
    fn front_end(images: &Images<HeapTerms>) -> (u64, bool) {
        let change = images.changes.front().unwrap();
        (change.image_id, change.end.unwrap().position.is_some())
    }

    /// karyos#1418 review at cc79981e (rev-b7's probe): an empty queue,
    /// five changes waiting behind an unpositioned retirement, and ONE
    /// adoption that brings a retirement and an arrival, as a replaced
    /// session does. Nothing is lost: the retirement of image 1 goes to
    /// the queue without its position, what fits follows, and the rest
    /// waits for room and comes once the application has taken changes.
    #[test]
    fn a_full_hold_and_one_more_change_in_one_adoption_lose_nothing() {
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        inbox.update(|state| {
            state.retired.push(5);
            state.arrived.push(image(6, 2));
        });
        images.adopt();
        happened.extend([(5, false), (6, true)]);
        in_order(images, &happened, 0);
        assert_eq!(images.changes_lost, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        assert_eq!(front_end(images), (1, false));
        let gone = take_all(images);
        images.adopt();
        in_order(images, &happened, gone);
        assert_eq!(to_come(images), [(6, true)]);
        assert!(images.held.is_empty());
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419: the changes keep their order whatever number of them
    /// waits. The hold rests at its bound; the change that finds it there
    /// sends its front to the queue, the retirement without the position
    /// it waited for, and what follows moves as the queue has room.
    /// Before, the next change was queued ahead of the retirement and of
    /// all behind it.
    #[test]
    fn a_change_that_finds_the_hold_at_its_bound_sends_its_front_first() {
        use karyos_sys::log_buffer::SealReason;
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (0, 6));
        assert_eq!(images.released.lock().unwrap().len(), 0);
        arrive(images, &inbox, &mut happened, 7);
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        assert_eq!(images.changes_lost, 0);
        let retired = images.changes.front().unwrap();
        assert_eq!((retired.image_id, retired.available), (1, false));
        let end = retired.end.unwrap();
        assert_eq!((end.reason, end.position), (SealReason::EndOfStream, None));
        assert_eq!(images.released.lock().unwrap().len(), 1, "its handle");
        // Taken between adoptions: what waited comes, then the next.
        let gone = take_all(images);
        arrive(images, &inbox, &mut happened, 8);
        in_order(images, &happened, gone);
        assert_eq!(to_come(images), [(7, true), (8, true)]);
        assert!(images.held.is_empty());
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419: with nothing taken, changes wait for room until the
    /// hold is at its bound too; only then does a change drop one, the
    /// queue's oldest, counted, and the order holds. Taking changes lets
    /// what waits move.
    #[test]
    fn a_change_is_lost_only_with_the_queue_and_the_hold_full() {
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        for id in 6..=12 {
            arrive(images, &inbox, &mut happened, id);
            in_order(images, &happened, 0);
        }
        assert_eq!((images.changes.len(), images.held.len()), (6, 6));
        assert_eq!(images.changes_lost, 0);
        arrive(images, &inbox, &mut happened, 13);
        in_order(images, &happened, 1);
        assert_eq!((images.changes.len(), images.held.len()), (6, 6));
        assert_eq!(images.changes_lost, 1, "the retirement of 1");
        images.changes.pop_front();
        images.changes.pop_front();
        images.adopt();
        in_order(images, &happened, 3);
        assert_eq!((images.changes.len(), images.held.len()), (6, 4));
        assert_eq!(images.changes_lost, 1);
    }

    /// karyos#1419: a forced move stops at the next retirement that still
    /// waits, which becomes the front and keeps waiting for its own
    /// position; the next change that finds the hold at its bound sends
    /// that one. The order holds over both, and nothing is lost.
    #[test]
    fn a_second_waiting_retirement_becomes_the_front_and_goes_next() {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        images.images.push(unpositioned(1).0);
        images.images.push(unpositioned(2).0);
        let mut happened = vec![(1, false), (2, false), (3, true)];
        inbox.update(|state| {
            state.retired.extend([1, 2]);
            state.arrived.push(image(3, 2));
        });
        images.adopt();
        in_order(images, &happened, 0);
        for id in 4..=6 {
            arrive(images, &inbox, &mut happened, id);
            in_order(images, &happened, 0);
        }
        assert_eq!((images.changes.len(), images.held.len()), (0, 6));
        // The first: the retirement of 1 goes, alone.
        arrive(images, &inbox, &mut happened, 7);
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (1, 6));
        assert!(
            matches!(images.held.front(), Some(Held::Retiring(image, _)) if image.id == 2),
            "the retirement of 2 is the front"
        );
        assert_eq!(front_end(images), (1, false));
        // The second: the retirement of 2, and what fits behind it.
        arrive(images, &inbox, &mut happened, 8);
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 2));
        assert_eq!(images.changes_lost, 0);
        let ends: Vec<_> = images
            .changes
            .iter()
            .take(2)
            .map(|change| (change.image_id, change.end.unwrap().position.is_some()))
            .collect();
        assert_eq!(ends, [(1, false), (2, false)]);
    }

    /// karyos#1419: what moves after a forced move goes on past a
    /// retirement whose end was positioned meanwhile; that one carries its
    /// position.
    #[test]
    fn a_retirement_positioned_meanwhile_moves_with_its_position() {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        let (two, mut position_two) = unpositioned(2);
        images.images.push(unpositioned(1).0);
        images.images.push(two);
        let mut happened = vec![(1, false), (2, false), (3, true)];
        inbox.update(|state| {
            state.retired.extend([1, 2]);
            state.arrived.push(image(3, 2));
        });
        images.adopt();
        for id in 4..=6 {
            arrive(images, &inbox, &mut happened, id);
        }
        in_order(images, &happened, 0);
        assert_eq!(images.held.len(), 6);
        position_two();
        arrive(images, &inbox, &mut happened, 7);
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        let ends: Vec<_> = images
            .changes
            .iter()
            .take(2)
            .map(|change| change.end.unwrap().position.is_some())
            .collect();
        assert_eq!(ends, [false, true]);
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419, a way in: a retirement whose end is positioned is a
    /// plain change; finding the hold at its bound it sends the front and
    /// keeps its place, with its position.
    #[test]
    fn a_positioned_retirement_at_the_bound_keeps_its_place() {
        use karyos_sys::log_buffer::SealReason;
        let (mut network, inbox, mut happened) =
            one_short(sealed_image(2, 2, Some(SealReason::EndOfStream)));
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        inbox.update(|state| state.retired.push(2));
        images.adopt();
        happened.push((2, false));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        let Some(Held::Change(last)) = images.held.back() else {
            unreachable!("a change waits")
        };
        assert!(last.end.unwrap().position.is_some(), "{last:?}");
        assert_eq!(images.released.lock().unwrap().len(), 2, "both handles");
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419, a way in: a join loss of an attached image.
    #[test]
    fn a_join_loss_at_the_bound_keeps_its_place() {
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        let loss = JoinLoss::new(0, 64);
        inbox.update(|state| {
            state.join_losses.push(PendingLoss {
                id: 2,
                session_id: 2,
                registration: 2,
                lane: Lane::ZERO,
                loss,
            });
        });
        images.adopt();
        happened.push((2, true));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        let Some(Held::Change(last)) = images.held.back() else {
            unreachable!("a change waits")
        };
        assert_eq!(last.join_loss, Some(loss));
        assert_eq!(front_end(images), (1, false));
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419, a way in: a second retirement that has to wait. It
    /// finds the hold at its bound, the first goes with what fits behind
    /// it, and it stays, the front, waiting for its position.
    #[test]
    fn a_waiting_retirement_at_the_bound_stays_in_the_hold() {
        let (mut network, inbox, mut happened) = one_short(unpositioned(2).0);
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        inbox.update(|state| state.retired.push(2));
        images.adopt();
        happened.push((2, false));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        assert!(
            matches!(images.held.front(), Some(Held::Retiring(image, _)) if image.id == 2),
            "the retirement of 2 waits"
        );
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419: the hold's bound is `max_changes`, or what was
    /// reserved for it if that is less (a queue may reserve more than it
    /// was asked); it never grows.
    #[test]
    fn the_hold_is_bounded_by_what_was_reserved() {
        for reserved in [3, 16] {
            let (mut network, inbox) = network();
            let images = images_of(&mut network);
            images.held = std::collections::VecDeque::with_capacity(reserved);
            let capacity = images.held.capacity();
            assert_ne!(capacity, images.max_changes, "{reserved}");
            let bound = capacity.min(images.max_changes);
            images.images.push(unpositioned(1).0);
            let mut happened = vec![(1, false), (2, true)];
            inbox.update(|state| {
                state.retired.push(1);
                state.arrived.push(image(2, 2));
            });
            images.adopt();
            let mut id = 3;
            while happened.len() < bound {
                arrive(images, &inbox, &mut happened, id);
                id += 1;
            }
            in_order(images, &happened, 0);
            assert_eq!((images.changes.len(), images.held.len()), (0, bound));
            arrive(images, &inbox, &mut happened, id);
            in_order(images, &happened, 0);
            let moved = (bound + 1).min(images.max_changes);
            assert_eq!(
                (images.changes.len(), images.held.len()),
                (moved, bound + 1 - moved),
                "{reserved}"
            );
            assert_eq!(images.held.capacity(), capacity, "{reserved}");
        }
    }

    /// karyos#1419: with nothing reserved for the hold nothing waits and
    /// nothing is pushed past what was reserved: a retirement goes at
    /// once, without its position.
    #[test]
    fn a_hold_of_no_room_holds_nothing() {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        images.held = std::collections::VecDeque::new();
        images.images.push(unpositioned(1).0);
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images.adopt();
        assert_eq!(to_come(images), [(1, false), (2, true)]);
        assert_eq!(images.changes.len(), 2);
        assert_eq!(images.held.capacity(), 0);
    }

    /// karyos#1067, as the review of karyos#1418 read it: a retirement at
    /// the front of the hold goes without its position after 10 000
    /// adoptions there, and what waited behind it follows.
    #[test]
    fn a_retirement_goes_after_ten_thousand_adoptions_at_the_front() {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        images.images.push(unpositioned(1).0);
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images.adopt();
        for _ in 0..ENDING_ADOPTIONS {
            images.adopt();
        }
        assert_eq!((images.changes.len(), images.held.len()), (0, 2));
        images.adopt();
        assert_eq!(to_come(images), [(1, false), (2, true)]);
        assert!(images.held.is_empty());
        assert_eq!(front_end(images), (1, false));
    }

    /// karyos#1419: a close lets no retirement wait for its position any
    /// more: what waits goes to the queue, then the images left are
    /// reported, in order.
    #[test]
    fn a_close_reports_what_waits_and_then_the_images_left() {
        let (mut network, inbox) = network();
        let images = images_of(&mut network);
        images.images.push(unpositioned(1).0);
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images.adopt();
        assert_eq!((images.changes.len(), images.held.len()), (0, 2));
        inbox.update(|state| state.closed = Some(ClientError::EmptyMessage));
        images.adopt();
        assert_eq!(to_come(images), [(1, false), (2, true), (2, false)]);
        assert!(images.held.is_empty(), "{}", images.held.len());
        assert_eq!(front_end(images), (1, false));
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1419: a close with the hold at its bound and an empty queue.
    /// What waits and the five images left are more than the queue's
    /// room; what does not fit waits for room, not for a position, and an
    /// application that takes every change gets them all, in order.
    #[test]
    fn a_close_with_the_hold_at_its_bound_loses_nothing() {
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        inbox.update(|state| state.closed = Some(ClientError::EmptyMessage));
        images.adopt();
        happened.extend((2..=6).map(|id| (id, false)));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 5));
        assert!(
            images
                .held
                .iter()
                .all(|held| matches!(held, Held::Change(_)))
        );
        let mut taken = Vec::new();
        while let Some(change) = network.next_image_change() {
            taken.push((change.image_id, change.available));
        }
        assert_eq!(taken, happened);
        assert_eq!(network.image_changes_lost(), 0);
        let images = images_of(&mut network);
        assert!(images.changes.is_empty() && images.held.is_empty());
    }

    /// karyos#1419: a close with a retirement still waiting for its
    /// position behind a full queue. The retirement stops waiting and
    /// becomes its change, without the position; its handle goes to the
    /// client's bin with the images left, so the hold owns no handle; a
    /// loop that takes changes gets every one, in order, and `None` only
    /// when the queue and the hold are both empty.
    #[test]
    fn a_close_lets_nothing_wait_and_keeps_no_handle() {
        let (mut network, inbox, mut happened) = one_short(unpositioned(2).0);
        let images = images_of(&mut network);
        arrive(images, &inbox, &mut happened, 6);
        inbox.update(|state| state.retired.push(2));
        images.adopt();
        happened.push((2, false));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        let binned = images.released.lock().unwrap().len();
        inbox.update(|state| state.closed = Some(ClientError::EmptyMessage));
        images.adopt();
        happened.extend((3..=6).map(|id| (id, false)));
        in_order(images, &happened, 0);
        assert_eq!((images.changes.len(), images.held.len()), (6, 5));
        assert!(
            images
                .held
                .iter()
                .all(|held| matches!(held, Held::Change(_)))
        );
        let Some(Held::Change(retired)) = images.held.front() else {
            unreachable!("the retirement of 2 waits for room")
        };
        assert_eq!((retired.image_id, retired.end.unwrap().position), (2, None));
        assert_eq!(
            images.released.lock().unwrap().len(),
            binned + 5,
            "the retirement's handle and the four images left"
        );
        let mut taken = Vec::new();
        while let Some(change) = network.next_image_change() {
            taken.push((change.image_id, change.available));
        }
        assert_eq!(taken, happened);
        assert_eq!(network.image_changes_lost(), 0);
        let images = images_of(&mut network);
        assert!(images.changes.is_empty() && images.held.is_empty());
    }

    /// karyos#1419: a close in an adoption that brings more than the
    /// queue's and the hold's free room together: the excess, and only
    /// that, is dropped, the oldest first, counted.
    #[test]
    fn a_close_past_both_bounds_drops_only_the_excess() {
        let (mut network, inbox, mut happened) = one_short(image(2, 2));
        let images = images_of(&mut network);
        for id in 6..=7 {
            arrive(images, &inbox, &mut happened, id);
        }
        assert_eq!((images.changes.len(), images.held.len()), (6, 1));
        inbox.update(|state| state.closed = Some(ClientError::EmptyMessage));
        images.adopt();
        happened.extend((2..=7).map(|id| (id, false)));
        assert_eq!(images.changes_lost, 1, "six left, room for five");
        in_order(images, &happened, 1);
        assert_eq!((images.changes.len(), images.held.len()), (6, 6));
    }

    /// karyos#1418 review (rev-b7's model, in the tree): random adoptions
    /// (join losses, retirements of positioned, plain and unpositioned
    /// images, arrivals, ends positioned at random, changes taken or not,
    /// a close) and after each one what [`in_order`] checks, the count of
    /// what is gone (taken plus lost), the loss itself (exactly what the
    /// adoption brought beyond the queue's and the hold's free room), no
    /// growth, and nothing waiting for a position after a close.
    #[test]
    fn a_model_of_random_adoptions_keeps_the_rule() {
        use karyos_sys::log_buffer::SealReason;
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
            fn below(&mut self, n: usize) -> usize {
                usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
            }
        }
        for seed in 1..=100_u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let (mut network, inbox) = network();
            let images = images_of(&mut network);
            let rooms = (images.held.capacity(), images.changes.capacity());
            let bound = images.max_changes.min(rooms.0);
            let mut happened: Vec<(u64, bool)> = Vec::new();
            let mut attached: Vec<u64> = Vec::new();
            let mut positioners: Vec<Box<dyn FnMut()>> = Vec::new();
            let mut taken = 0_usize;
            let mut next_id = 1_u64;
            for step in 0..300_u32 {
                let at = format!("seed {seed} step {step}");
                if !positioners.is_empty() && rng.below(3) == 0 {
                    let index = rng.below(positioners.len());
                    let mut position = positioners.swap_remove(index);
                    position();
                }
                let mut losses: Vec<u64> = Vec::new();
                if !attached.is_empty() && rng.below(5) == 0 {
                    losses.push(attached[rng.below(attached.len())]);
                }
                let mut retire: Vec<u64> = Vec::new();
                for _ in 0..rng.below(3) {
                    if attached.is_empty() {
                        break;
                    }
                    let index = rng.below(attached.len());
                    retire.push(attached.remove(index));
                }
                let mut arrivals: Vec<Image<HeapTerms>> = Vec::new();
                for _ in 0..rng.below(3) {
                    let id = next_id;
                    next_id += 1;
                    match rng.below(3) {
                        0 => arrivals.push(image(id, 2)),
                        1 => arrivals.push(sealed_image(id, 2, Some(SealReason::EndOfStream))),
                        _ => {
                            let (image, position) = unpositioned(id);
                            positioners.push(position);
                            arrivals.push(image);
                        }
                    }
                }
                let close = rng.below(120) == 0;
                let before = happened.len();
                happened.extend(losses.iter().map(|id| (*id, true)));
                happened.extend(retire.iter().map(|id| (*id, false)));
                for image in &arrivals {
                    happened.push((image.id, true));
                    attached.push(image.id);
                }
                if close {
                    happened.extend(attached.drain(..).map(|id| (id, false)));
                }
                let brought = happened.len() - before;
                inbox.update(move |state| {
                    for id in losses {
                        state.join_losses.push(PendingLoss {
                            id,
                            session_id: 2,
                            registration: id,
                            lane: Lane::ZERO,
                            loss: JoinLoss::new(0, 64),
                        });
                    }
                    state.retired.extend(retire);
                    state.arrived.extend(arrivals);
                    if close {
                        state.closed = Some(ClientError::EmptyMessage);
                    }
                });
                let free =
                    (images.max_changes - images.changes.len()) + (bound - images.held.len());
                let lost_before = images.changes_lost;
                images.adopt();
                assert_eq!(
                    images.changes_lost - lost_before,
                    u64::try_from(brought.saturating_sub(free)).unwrap(),
                    "{at}: lost exactly what did not fit"
                );
                let gone = happened.len() - to_come(images).len();
                in_order(images, &happened, gone);
                assert_eq!(
                    u64::try_from(gone).unwrap(),
                    u64::try_from(taken).unwrap() + images.changes_lost,
                    "{at}"
                );
                assert_eq!(
                    (images.held.capacity(), images.changes.capacity()),
                    rooms,
                    "{at}"
                );
                if close {
                    assert!(
                        images
                            .held
                            .iter()
                            .all(|held| matches!(held, Held::Change(_))),
                        "{at}: a handle held after a close"
                    );
                }
                let take = match seed % 4 {
                    0 => 0,
                    1 => usize::MAX,
                    2 => rng.below(4),
                    _ => usize::from(step % 7 == 0) * usize::MAX,
                };
                let mut n = 0;
                while n < take {
                    let Some(change) = images.changes.pop_front() else {
                        break;
                    };
                    let expected = happened[happened.len() - to_come(images).len() - 1];
                    assert_eq!((change.image_id, change.available), expected, "{at}: taken");
                    taken += 1;
                    n += 1;
                }
                if close {
                    break;
                }
            }
        }
    }

    /// #440 review F1: one adoption's worst case, every image retired, as
    /// many arriving and a close draining them, is `3 * max_images`
    /// changes: all are queued, none lost.
    #[test]
    fn one_adoption_queues_every_change() {
        let max_images = 2;
        let inbox = Arc::new(Inbox::new(max_images));
        let mut images = Images {
            registration: 1,
            bound: None,
            inbox: Arc::clone(&inbox),
            released: Arc::new(Mutex::new(Vec::with_capacity(4 * max_images))),
            images: Vec::with_capacity(max_images),
            next: 0,
            closed: None,
            changes: std::collections::VecDeque::with_capacity(3 * max_images),
            max_changes: 3 * max_images,
            changes_lost: 0,
            held: std::collections::VecDeque::new(),
        };
        images.images.push(image(1, 1));
        images.images.push(image(2, 2));
        inbox.update(|state| {
            state.retired.extend([1, 2]);
            state.arrived.push(image(3, 3));
            state.arrived.push(image(4, 4));
            state.closed = Some(ClientError::EmptyMessage);
        });
        images.adopt();
        let seen: Vec<(u64, bool)> = images
            .changes
            .iter()
            .map(|change| (change.image_id, change.available))
            .collect();
        assert_eq!(
            seen,
            [
                (1, false),
                (2, false),
                (3, true),
                (4, true),
                (3, false),
                (4, false)
            ]
        );
        assert_eq!(images.changes_lost, 0);
        assert!(images.changes.iter().all(|change| change.end.is_none()));
    }

    /// karyos#1431: a state built by hand to fill the client's bin to its
    /// reserve, `bin_reserve(1)` = 5 handles with `max_images` 1, in one
    /// adoption: three retirements waiting in the hold (its bound, which no
    /// sequence of adoptions fills with retirements alone), the image taken
    /// retiring too, and the image that took its slot arriving with a
    /// close. The bin was reserved for it: the adoption allocates nothing,
    /// the bin keeps its capacity, and no change is lost.
    #[test]
    fn a_hand_built_state_fills_the_bin_to_its_reserve_without_growing() {
        let max_images = 1;
        let max_changes = CHANGES_PER_IMAGE * max_images;
        let inbox = Arc::new(Inbox::new(max_images));
        let mut images = Images {
            registration: 1,
            bound: None,
            inbox: Arc::clone(&inbox),
            released: Arc::new(Mutex::new(Vec::with_capacity(bin_reserve(max_images)))),
            images: Vec::with_capacity(max_images),
            next: 0,
            closed: None,
            changes: std::collections::VecDeque::with_capacity(max_changes),
            max_changes,
            changes_lost: 0,
            held: std::collections::VecDeque::with_capacity(max_changes),
        };
        for id in 1..=3 {
            images.held.push_back(Held::Retiring(unpositioned(id).0, 0));
        }
        images.images.push(unpositioned(4).0);
        inbox.update(|state| {
            state.retired.push(4);
            state.arrived.push(image(5, 5));
            state.closed = Some(ClientError::EmptyMessage);
        });
        let capacity = images.released.lock().unwrap().capacity();
        assert!(capacity >= bin_reserve(max_images));
        let ((), operations) = karyos_sys::alloc_count::count(|| images.adopt());
        assert_eq!(operations, 0, "the adoption allocates");
        let released = images.released.lock().unwrap();
        assert_eq!(released.len(), bin_reserve(max_images), "every handle");
        assert_eq!(released.capacity(), capacity);
        drop(released);
        assert!(
            images
                .held
                .iter()
                .all(|held| matches!(held, Held::Change(_)))
        );
        assert_eq!(
            to_come(&images),
            [
                (1, false),
                (2, false),
                (3, false),
                (4, false),
                (5, true),
                (5, false)
            ]
        );
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1431: the most rev-b7 brought to the bin between two drains
    /// from states adoptions produce (its review of #1443), for
    /// `max_images` M: M images retire and wait at the hold's front, M / 2
    /// arrive and retire one by one, M more arrive; then, as two services
    /// of the client leave them with no adoption between, those M retire
    /// and M more arrive. After the drain, one adoption brings M + M / 2
    /// handles, allocating nothing, and the drop of the subscription the
    /// rest, `3 * M + M / 2` in all: within the reserve, which keeps its
    /// capacity. Every image is sealed for a clean end, never positioned.
    #[test]
    fn the_most_adoptions_bring_between_two_drains_stays_within_the_reserve() {
        // karyos#1433: the locks a network subscription's poll takes at an
        // adoption are made with the inbox and the bin (the standard
        // library's mutex allocates at its first lock on macOS).
        let fresh: Inbox<HeapTerms> = Inbox::new(1);
        let (refused, operations) = karyos_sys::alloc_count::count(|| fresh.refused());
        assert_eq!((refused, operations), (0, 0), "the inbox's first lock");
        let fresh: Released<HeapTerms> = image_bin(1);
        let (free, operations) = karyos_sys::alloc_count::count(|| fresh.try_lock().is_ok());
        assert_eq!((free, operations), (true, 0), "the bin's first lock");
        for max_images in [1_usize, 2, 3, 4, 8] {
            let max_changes = CHANGES_PER_IMAGE * max_images;
            let reserve = bin_reserve(max_images);
            let inbox = Arc::new(Inbox::new(max_images));
            let bin: Released<HeapTerms> = Arc::new(Mutex::new(Vec::with_capacity(reserve)));
            let capacity = bin.lock().unwrap().capacity();
            let mut images = Images {
                registration: 1,
                bound: None,
                inbox: Arc::clone(&inbox),
                released: Arc::clone(&bin),
                images: Vec::with_capacity(max_images),
                next: 0,
                closed: None,
                changes: std::collections::VecDeque::with_capacity(max_changes),
                max_changes,
                changes_lost: 0,
                held: std::collections::VecDeque::with_capacity(max_changes),
            };
            let mut positions = Vec::new();
            let mut next_id = 1_u64;
            let mut arrive = |inbox: &Inbox<HeapTerms>, count: usize| -> Vec<u64> {
                (0..count)
                    .map(|_| {
                        let id = next_id;
                        next_id += 1;
                        let (image, position) = unpositioned(id);
                        positions.push(position);
                        inbox.update(|state| state.arrived.push(image));
                        id
                    })
                    .collect()
            };
            let retire = |inbox: &Inbox<HeapTerms>, ids: &[u64]| {
                for id in ids {
                    assert!(inbox.retire(*id).is_none(), "a taken image");
                }
            };
            let first = arrive(&inbox, max_images);
            images.adopt();
            retire(&inbox, &first);
            images.adopt();
            for _ in 0..max_images / 2 {
                let one = arrive(&inbox, 1);
                images.adopt();
                retire(&inbox, &one);
                images.adopt();
            }
            let last = arrive(&inbox, max_images);
            images.adopt();
            // Two services of the client, the subscription adopting nothing.
            retire(&inbox, &last);
            let _ = arrive(&inbox, max_images);
            assert_eq!(bin.lock().unwrap().drain(..).count(), 0, "{max_images}");
            let ((), operations) = karyos_sys::alloc_count::count(|| images.adopt());
            assert_eq!(operations, 0, "{max_images}: the adoption allocates");
            assert_eq!(
                bin.lock().unwrap().len(),
                max_images + max_images / 2,
                "{max_images}"
            );
            assert_eq!(images.changes_lost, 0, "{max_images}");
            drop(images);
            let bin = bin.lock().unwrap();
            assert_eq!(
                bin.len(),
                CHANGES_PER_IMAGE * max_images + max_images / 2,
                "{max_images}"
            );
            assert!(bin.len() <= reserve, "{max_images}");
            assert_eq!(bin.capacity(), capacity, "{max_images}");
        }
    }

    /// karyos#1431 (rev-b7's reading of `Drop for Images`): the client
    /// reaches the inbox of a subscription that another thread then drops
    /// (a subscription is `Send`), and the attach it completes arrives
    /// after the drop took what had arrived, before the inbox goes. That
    /// image goes back to the client to release, with its slot freed, not
    /// into an inbox nobody reads; one that arrived before the drop went
    /// to the bin with it. `attached` does no more than call
    /// [`Network::hand_over`] and release what comes back.
    #[test]
    fn an_image_attached_while_its_subscription_drops_goes_back_to_the_client() {
        fn send<S: Send>(_: &S) {}
        let (mut subscription, inbox) = network();
        send(&subscription);
        let bin = Arc::clone(&images_of(&mut subscription).released);
        let slot = |id: u64| Slot {
            id,
            image: id,
            session_id: 2,
            attached: true,
        };
        let mut client_side = Network {
            registration: 1,
            inbox: Arc::downgrade(&inbox),
            released: Arc::clone(&bin),
            slots: vec![slot(6), slot(7)],
            closed: false,
            role: SubscriberRole::Required,
            rejoin: RejoinPolicy::default(),
            reads: Reads::First,
            building: Vec::new(),
        };
        assert!(
            client_side.hand_over(&inbox, image(6, 2)).is_none(),
            "taken by the drop"
        );
        // `inbox` is the client's handle, as `attached` holds it after
        // upgrading its weak one, across the drop.
        drop(subscription);
        assert_eq!(bin.lock().unwrap().len(), 1, "the image arrived before");
        assert!(
            client_side.hand_over(&inbox, image(7, 2)).is_some(),
            "given back to release"
        );
        let slots: Vec<u64> = client_side.slots.iter().map(|slot| slot.id).collect();
        assert_eq!(slots, [6], "the slot of the image given back is free");
        assert!(inbox.state.lock().unwrap().arrived.is_empty());
    }

    /// A retired image's change carries its stream's terminal seal: the
    /// clean end, the unclean one, and none for an unsealed image and for
    /// an arrival.
    #[test]
    fn a_retired_images_change_carries_its_end() {
        use karyos_sys::log_buffer::SealReason;
        let max_images = 4;
        let inbox = Arc::new(Inbox::new(max_images));
        let mut images = Images {
            registration: 1,
            bound: None,
            inbox: Arc::clone(&inbox),
            released: Arc::new(Mutex::new(Vec::with_capacity(4 * max_images))),
            images: Vec::with_capacity(max_images),
            next: 0,
            closed: None,
            changes: std::collections::VecDeque::with_capacity(3 * max_images),
            max_changes: 3 * max_images,
            changes_lost: 0,
            held: std::collections::VecDeque::new(),
        };
        images
            .images
            .push(sealed_image(1, 1, Some(SealReason::EndOfStream)));
        images
            .images
            .push(sealed_image(2, 2, Some(SealReason::ImageRetired)));
        images.images.push(image(3, 3));
        inbox.update(|state| {
            state.retired.extend([1, 2, 3]);
            state
                .arrived
                .push(sealed_image(4, 4, Some(SealReason::EndOfStream)));
        });
        images.adopt();
        let seen: Vec<(u64, bool, Option<ImageEnd>)> = images
            .changes
            .iter()
            .map(|change| (change.image_id, change.available, change.end))
            .collect();
        // No publisher ever took the logs, so each seal positions at 0.
        assert_eq!(
            seen,
            [
                (
                    1,
                    false,
                    Some(ImageEnd::new(SealReason::EndOfStream, Some(0)))
                ),
                (
                    2,
                    false,
                    Some(ImageEnd::new(SealReason::ImageRetired, Some(0)))
                ),
                (3, false, None),
                (4, true, None),
            ]
        );
        // A close drains what is left with its seal too.
        inbox.update(|state| state.closed = Some(ClientError::EmptyMessage));
        images.adopt();
        let drained = images.changes.back().unwrap();
        assert_eq!(
            (drained.image_id, drained.available, drained.end),
            (
                4,
                false,
                Some(ImageEnd::new(SealReason::EndOfStream, Some(0)))
            )
        );
    }

    /// A network subscription of no image yet, and its client's inbox.
    fn network() -> (
        Subscription<karyos_sys::term_bytes::HeapTerms>,
        Arc<Inbox<karyos_sys::term_bytes::HeapTerms>>,
    ) {
        let inbox = Arc::new(Inbox::new(2));
        let subscription = Subscription {
            kind: Kind::Images(Images {
                registration: 1,
                bound: None,
                inbox: Arc::clone(&inbox),
                released: Arc::new(Mutex::new(Vec::with_capacity(bin_reserve(2)))),
                images: Vec::with_capacity(2),
                next: 0,
                closed: None,
                changes: std::collections::VecDeque::with_capacity(6),
                max_changes: 6,
                changes_lost: 0,
                held: std::collections::VecDeque::with_capacity(6),
            }),
        };
        (subscription, inbox)
    }

    /// Item 57 (FFI F4): an image that arrives between `adopt` and
    /// `poll_adopted` is not read by that poll, and its size does not count
    /// before it is adopted; the next adoption takes it.
    #[test]
    fn an_image_arriving_after_adopt_waits_for_the_next() {
        let (mut subscription, inbox) = network();
        subscription.adopt();
        assert_eq!(subscription.max_message_length(), 0);
        let arrived = image(1, 1);
        let max = arrived.subscription.max_message_length();
        inbox.update(|state| state.arrived.push(arrived));
        let poll = subscription
            .poll_adopted(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert_eq!((poll.delivered, poll.stopped_at_seal), (0, false));
        assert_eq!(subscription.image_count(), 0, "not adopted by the poll");
        assert_eq!(subscription.max_message_length(), 0);
        subscription.adopt();
        assert_eq!(subscription.image_count(), 1);
        assert_eq!(subscription.max_message_length(), max);
    }

    /// Item 57 (FFI F4): an image's successor of a larger term, offered
    /// after `adopt`, is not read by `poll_adopted`, which stops at the
    /// seal; the next adoption moves the image, the largest message grows,
    /// and a message of exactly that length is delivered.
    #[test]
    fn an_image_successor_offered_after_adopt_waits_for_the_next() {
        let (mut subscription, _inbox) = network();
        let (held, mut later) = crate::subscription::testing::at_seal();
        if let Kind::Images(images) = &mut subscription.kind {
            images.images.push(Image {
                id: 1,
                registration: 1,
                session_id: 1,
                lane: Lane::ZERO,
                subscription: ImageReader::First(held),
            });
        }
        subscription.adopt();
        let before = subscription.max_message_length();
        let max = later.offer();
        let mut seen = Vec::new();
        let poll = subscription
            .poll_adopted(|bytes, _| seen.push(bytes.len()), MessageLimit::new(8))
            .unwrap();
        assert!(poll.stopped_at_seal);
        assert_eq!(poll.delivered, 0);
        assert_eq!(subscription.max_message_length(), before);
        subscription.adopt();
        assert_eq!(subscription.max_message_length(), max);
        let poll = subscription
            .poll_adopted(|bytes, _| seen.push(bytes.len()), MessageLimit::new(8))
            .unwrap();
        assert!(!poll.stopped_at_seal);
        assert_eq!(seen, [max as usize]);
    }

    /// DESIGN's P1 on #499, for an image: a fenced cutover of an image held
    /// at its seal is reported as that image's close by the next
    /// `poll_adopted` after an adoption, which no longer stops at the seal.
    #[test]
    fn an_image_whose_cutover_was_fenced_is_reported_closed() {
        let (mut subscription, _inbox) = network();
        let (held, later) = crate::subscription::testing::at_seal();
        if let Kind::Images(images) = &mut subscription.kind {
            images.images.push(Image {
                id: 1,
                registration: 1,
                session_id: 1,
                lane: Lane::ZERO,
                subscription: ImageReader::First(held),
            });
        }
        subscription.adopt();
        let poll = subscription
            .poll_adopted(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert!(poll.stopped_at_seal);
        later.fence();
        subscription.adopt();
        let poll = subscription
            .poll_adopted(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert!(!poll.stopped_at_seal);
        let stop = poll.stopped.unwrap();
        assert!(stop.summary.closed.is_some(), "{stop:?}");
    }

    /// A provider that never answers: what `rejoin_with` takes.
    struct Never;

    impl crate::merge::ReplayProvider for Never {
        fn replay(&mut self, _: &crate::merge::ReplayRequest) -> crate::merge::ReplayStatus {
            crate::merge::ReplayStatus::Pending
        }

        fn cancel(&mut self) {}
    }

    /// A provider with no replay to give.
    struct Unavailable;

    impl crate::merge::ReplayProvider for Unavailable {
        fn replay(&mut self, _: &crate::merge::ReplayRequest) -> crate::merge::ReplayStatus {
            crate::merge::ReplayStatus::Unavailable(crate::merge::ReplayUnavailable::NoRecording)
        }

        fn cancel(&mut self) {}
    }

    /// karyos#1455: the gap of a recovery that fell back reaches the
    /// caller of `RejoiningSubscription::poll`, the Rust entry, as it
    /// reaches the caller of `poll_adopted`, which the C ABI uses. The
    /// provider has no recording, so the secondary policy applies, and
    /// the stop that says so carries the range lost in the end, the
    /// overrun's own: exactly one stop does.
    #[test]
    fn a_rejoining_poll_reports_the_gap_of_a_recovery_that_fell_back() {
        use crate::subscription::{MessageLimit, RejoinOutcome, Secondary};
        use karyos_sys::log_buffer::AppendOptions;

        for adopted in [false, true] {
            let buffer = Arc::new(
                LogBuffer::new(LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 2,
                    mtu: DEFAULT_MTU,
                    max_reserved: MIN_TERM_LENGTH / 8,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                    publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                    schedule_capacity: 0,
                })
                .unwrap(),
            );
            let mut conductor = buffer.conductor_owned().unwrap();
            let source = karyos_protocol::trace_hook::PublicationIdentity {
                driver: [7, 8],
                registration: 9,
                stream_id: 2,
                session_id: 1,
                incarnation: 1,
            };
            let subscription =
                ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap())
                    .with_loss_reports(crate::loss::LossReporter {
                        publication: source,
                        registration: 10,
                        reports: Arc::new(crate::loss::LossReports::default()),
                    });
            let mut rejoining = Subscription {
                kind: Kind::Stream(Box::new(subscription)),
            }
            .rejoin_with(Box::new(Unavailable), Secondary::RejoinAtHead)
            .unwrap();
            // More than the buffer's terms, none of it read.
            let mut publication = buffer.publication_owned().unwrap().unwrap();
            for _ in 0..300 {
                let _ = publication.append(&[1; 3000], AppendOptions::default());
                let _ = conductor.duty_cycle().unwrap();
            }
            let mut stops = Vec::new();
            for _ in 0..8 {
                let poll = if adopted {
                    rejoining.adopt();
                    rejoining.poll_adopted(|_, _| {}, MessageLimit::new(8))
                } else {
                    rejoining.poll(|_, _| {}, MessageLimit::new(8))
                }
                .unwrap();
                stops.extend(poll.stopped);
            }
            let overrun = stops.iter().find_map(|stop| stop.summary.overrun).unwrap();
            assert!(overrun.lost_to > overrun.from, "{overrun:?}");
            let fallen: Vec<_> = stops
                .iter()
                .filter(|stop| {
                    matches!(
                        stop.summary.rejoin,
                        Some(RejoinOutcome::ReplayFallback { .. })
                    )
                })
                .collect();
            assert_eq!(fallen.len(), 1, "adopted {adopted}: {stops:?}");
            assert_eq!(
                fallen.first().unwrap().fallen_back,
                Some(overrun),
                "adopted {adopted}: {stops:?}"
            );
            let named = stops
                .iter()
                .filter(|stop| stop.fallen_back.is_some())
                .count();
            assert_eq!(named, 1, "adopted {adopted}: {stops:?}");
        }
    }

    /// F9-0 (ffi-archive.md): a stream subscription that names its
    /// publication becomes a rejoin of that source, and is given back
    /// unchanged by `into_subscription`; one that names none, and a
    /// network subscription, are refused and handed back.
    #[test]
    fn a_subscription_rejoins_only_with_a_source_of_its_own() {
        use crate::subscription::Secondary;

        let source = karyos_protocol::trace_hook::PublicationIdentity {
            driver: [7, 8],
            registration: 9,
            stream_id: 2,
            session_id: 1,
            incarnation: 1,
        };
        let named = image(1, 1)
            .subscription
            .first()
            .with_loss_reports(crate::loss::LossReporter {
                publication: source,
                registration: 10,
                reports: Arc::new(crate::loss::LossReports::default()),
            });
        let stream = |subscription| Subscription {
            kind: Kind::Stream(Box::new(subscription)),
        };
        // A subscription that closes on an overrun: the rejoin sets that
        // policy aside.
        let mut named = named;
        let _ = named.replace_rejoin(crate::subscription::RejoinPolicy::Close);
        let rejoining = stream(named)
            .rejoin_with(Box::new(Never), Secondary::RejoinAtHead)
            .unwrap();
        assert_eq!(*rejoining.source(), source);
        assert!(!rejoining.is_recovering());
        assert_eq!(rejoining.merge_failure(), None);
        let back = rejoining.into_subscription().unwrap();
        // Its own policy, set aside while it rejoined, comes back.
        let Kind::Stream(mut back) = back.kind else {
            panic!("not a stream");
        };
        assert!(matches!(
            back.replace_rejoin(crate::subscription::RejoinPolicy::RejoinAtHead),
            crate::subscription::RejoinPolicy::Close
        ));

        let refused = stream(image(2, 2).subscription.first())
            .rejoin_with(Box::new(Never), Secondary::RejoinAtHead)
            .unwrap_err();
        assert!(matches!(refused.error, ClientError::InvalidOptions { .. }));
        assert!(matches!(refused.subscription.kind, Kind::Stream(_)));

        let network = Subscription {
            kind: Kind::Images(Images {
                registration: 1,
                bound: None,
                inbox: Arc::new(Inbox::new(1)),
                released: Arc::new(Mutex::new(Vec::new())),
                images: Vec::new(),
                next: 0,
                closed: None,
                changes: std::collections::VecDeque::new(),
                max_changes: 3,
                changes_lost: 0,
                held: std::collections::VecDeque::new(),
            }),
        };
        let refused = network
            .rejoin_with(Box::new(Never), Secondary::RejoinAtHead)
            .unwrap_err();
        assert!(matches!(refused.error, ClientError::InvalidOptions { .. }));
        assert!(matches!(refused.subscription.kind, Kind::Images(_)));
    }

    /// A subscription of `lane` of session `session` over its own log,
    /// sealed for `reason` without positioning the seal yet, and a closure
    /// that runs the conductor's duty cycle to position it.
    fn unpositioned_lane(
        session: i32,
        lane: Lane,
        reason: karyos_sys::log_buffer::SealReason,
    ) -> (ClientSubscription<HeapTerms>, Box<dyn FnMut()>) {
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane,
                session_id: session,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        conductor.seal_with_reason(reason).unwrap();
        let position = move || {
            let _ = conductor.duty_cycle().unwrap();
        };
        (subscription, Box::new(position))
    }

    /// Builds an every-lane [`Image`] from already constructed lane
    /// subscriptions.
    fn every_lane_image_from(
        id: u64,
        session: i32,
        lanes: Vec<(Lane, ClientSubscription<HeapTerms>)>,
    ) -> Image<HeapTerms> {
        let profile = crate::aggregate::image_profile(&lanes).unwrap();
        let reader = AggregateSubscription::of_image(profile, lanes).unwrap();
        Image {
            id,
            registration: id,
            session_id: session,
            lane: Lane::ZERO,
            subscription: ImageReader::Every(Box::new(reader)),
        }
    }

    /// karyos#1479: for an every-lane network image whose lane 0 seal is
    /// already positioned while later lanes are sealed and still
    /// unpositioned, initial adoption must hold the retirement until every
    /// sealed lane positions, preserving FIFO order, exact lane order and
    /// data, clean all-EOS collapsing, and unchanged queue/hold capacities.
    #[test]
    fn adopt_holds_every_lane_retirement_when_a_later_lane_seal_is_unpositioned() {
        use karyos_sys::log_buffer::SealReason;

        let max_changes = Reads::Every { named: None }.max_changes(1).unwrap();
        let inbox = Arc::new(Inbox::new(1));
        let mut images = Images {
            registration: 1,
            bound: None,
            inbox: Arc::clone(&inbox),
            released: image_bin(1),
            images: Vec::with_capacity(2),
            next: 0,
            closed: None,
            changes: std::collections::VecDeque::with_capacity(max_changes),
            max_changes,
            changes_lost: 0,
            held: std::collections::VecDeque::with_capacity(max_changes),
        };
        let rooms = (images.held.capacity(), images.changes.capacity());

        let lane0 = sealed_lane(1, Lane::ZERO, Some(SealReason::ImageRetired));
        let (lane1, mut pos1) =
            unpositioned_lane(1, Lane::try_new(1).unwrap(), SealReason::ImageRetired);
        let (lane2, mut pos2) =
            unpositioned_lane(1, Lane::try_new(2).unwrap(), SealReason::ImageRetired);
        let (lane3, mut pos3) =
            unpositioned_lane(1, Lane::try_new(3).unwrap(), SealReason::ImageRetired);
        let img1 = every_lane_image_from(
            1,
            1,
            vec![
                (Lane::ZERO, lane0),
                (Lane::try_new(1).unwrap(), lane1),
                (Lane::try_new(2).unwrap(), lane2),
                (Lane::try_new(3).unwrap(), lane3),
            ],
        );

        images.images.push(img1);
        inbox.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images.adopt();

        assert_eq!(images.held.len(), 2);
        assert!(
            matches!(images.held.front(), Some(Held::Retiring(image, 0)) if image.id == 1),
            "image 1 should wait in Held::Retiring until lanes 1..3 position"
        );
        assert!(images.changes.is_empty(), "queued={:?}", queued(&images));
        assert!(images.released.lock().unwrap().is_empty());

        // Positioning only lanes 1 and 2 keeps image 1 held while lane 3
        // remains unpositioned.
        pos1();
        pos2();
        images.adopt();
        assert_eq!(images.held.len(), 2);
        assert!(images.changes.is_empty(), "queued={:?}", queued(&images));
        assert!(images.released.lock().unwrap().is_empty());

        // Once lane 3 positions, the retirement releases whole in lane
        // order, followed by the queued arrival of image 2, with zero
        // allocations on the hot adoption path.
        pos3();
        let ((), allocs) = karyos_sys::alloc_count::count(|| images.adopt());
        assert_eq!(allocs, 0, "settling an every-lane retirement allocates");

        let end = Some(ImageEnd::new(SealReason::ImageRetired, Some(0)));
        assert_eq!(
            queued(&images),
            [
                (1, false, 0, end),
                (1, false, 1, end),
                (1, false, 2, end),
                (1, false, 3, end),
                (2, true, 0, None),
            ]
        );
        assert!(images.held.is_empty());
        assert_eq!(images.released.lock().unwrap().len(), 1);
        assert_eq!(images.changes_lost, 0);
        assert_eq!((images.held.capacity(), images.changes.capacity()), rooms);

        // Clean all-EOS collapsing: lane 0 already positioned EOS and lane
        // 1 unpositioned EOS waits until lane 1 positions, then collapses
        // to the single lane-0 change.
        let eos0 = sealed_lane(3, Lane::ZERO, Some(SealReason::EndOfStream));
        let (eos1, mut pos_eos1) =
            unpositioned_lane(3, Lane::try_new(1).unwrap(), SealReason::EndOfStream);
        images.changes.clear();
        images.images.push(every_lane_image_from(
            3,
            3,
            vec![(Lane::ZERO, eos0), (Lane::try_new(1).unwrap(), eos1)],
        ));
        inbox.update(|state| state.retired.push(3));
        images.adopt();
        assert_eq!(images.held.len(), 1);
        assert!(images.changes.is_empty());

        pos_eos1();
        images.adopt();
        assert_eq!(
            queued(&images),
            [(
                3,
                false,
                0,
                Some(ImageEnd::new(SealReason::EndOfStream, Some(0)))
            )]
        );
        assert!(images.held.is_empty());
        assert_eq!(images.released.lock().unwrap().len(), 2);
        assert_eq!(images.changes_lost, 0);
    }

    /// karyos#1479: an every-lane retirement held for an unpositioned later
    /// lane still obeys the `ENDING_ADOPTIONS` expiry bound and the hold
    /// overflow bound, and legitimately unsealed lanes are not held.
    #[test]
    fn every_lane_unpositioned_retirement_keeps_expiry_overflow_and_unsealed_rules() {
        use karyos_sys::log_buffer::SealReason;

        // 1. Expiry after `ENDING_ADOPTIONS` adoptions at the front.
        let (mut network_exp, inbox_exp) = network();
        let images_exp = images_of(&mut network_exp);
        let lane0 = sealed_lane(1, Lane::ZERO, Some(SealReason::ImageRetired));
        let (lane1, _never_positioned) =
            unpositioned_lane(1, Lane::try_new(1).unwrap(), SealReason::ImageRetired);
        images_exp.images.push(every_lane_image_from(
            1,
            1,
            vec![(Lane::ZERO, lane0), (Lane::try_new(1).unwrap(), lane1)],
        ));
        inbox_exp.update(|state| {
            state.retired.push(1);
            state.arrived.push(image(2, 2));
        });
        images_exp.adopt();
        for _ in 0..ENDING_ADOPTIONS {
            images_exp.adopt();
        }
        assert_eq!((images_exp.changes.len(), images_exp.held.len()), (0, 2));
        images_exp.adopt();
        assert_eq!(
            queued(images_exp),
            [
                (
                    1,
                    false,
                    0,
                    Some(ImageEnd::new(SealReason::ImageRetired, Some(0)))
                ),
                (
                    1,
                    false,
                    1,
                    Some(ImageEnd::new(SealReason::ImageRetired, None))
                ),
                (2, true, 0, None),
            ]
        );
        assert!(images_exp.held.is_empty());
        assert_eq!(images_exp.released.lock().unwrap().len(), 1);
        assert_eq!(images_exp.changes_lost, 0);

        // 2. Hold overflow bound: reaching `max_changes` evicts the front
        // held every-lane retirement without growing the queues or losing
        // changes while the queue has room.
        let (mut network_ovf, inbox_ovf) = network();
        let images_ovf = images_of(&mut network_ovf);
        let rooms = (images_ovf.held.capacity(), images_ovf.changes.capacity());
        let ovf0 = sealed_lane(1, Lane::ZERO, Some(SealReason::ImageRetired));
        let (ovf1, _ovf_unpos) =
            unpositioned_lane(1, Lane::try_new(1).unwrap(), SealReason::ImageRetired);
        images_ovf.images.push(every_lane_image_from(
            1,
            1,
            vec![(Lane::ZERO, ovf0), (Lane::try_new(1).unwrap(), ovf1)],
        ));
        inbox_ovf.update(|state| state.retired.push(1));
        images_ovf.adopt();
        let mut happened = vec![(1, false)];
        for id in 2..=6 {
            arrive(images_ovf, &inbox_ovf, &mut happened, id);
        }
        assert_eq!((images_ovf.changes.len(), images_ovf.held.len()), (0, 6));
        arrive(images_ovf, &inbox_ovf, &mut happened, 7);
        // Image 1 expands to 2 changes (lanes 0 and 1), then 4 arrivals fit
        // into the 6-change queue, leaving arrival 6 and arrival 7 in hold.
        assert_eq!((images_ovf.changes.len(), images_ovf.held.len()), (6, 2));
        assert_eq!(images_ovf.changes_lost, 0);
        assert_eq!(
            (images_ovf.held.capacity(), images_ovf.changes.capacity()),
            rooms
        );
        assert_eq!(
            queued(images_ovf).get(..2),
            Some(
                &[
                    (
                        1,
                        false,
                        0,
                        Some(ImageEnd::new(SealReason::ImageRetired, Some(0)))
                    ),
                    (
                        1,
                        false,
                        1,
                        Some(ImageEnd::new(SealReason::ImageRetired, None))
                    ),
                ][..]
            )
        );
        assert_eq!(images_ovf.released.lock().unwrap().len(), 1);

        // 3. Legitimately unsealed edges: neither an all-unsealed image nor
        // one with a positioned lane 0 and an unsealed later lane is held.
        let (mut network_unsealed, inbox_unsealed) = network();
        let images_unsealed = images_of(&mut network_unsealed);
        images_unsealed
            .images
            .push(every_lane_image(1, 1, &[None, None, None]));
        images_unsealed.images.push(every_lane_image(
            2,
            2,
            &[Some(SealReason::ImageRetired), None],
        ));
        inbox_unsealed.update(|state| state.retired.extend([1, 2]));
        images_unsealed.adopt();
        assert!(images_unsealed.held.is_empty());
        assert_eq!(
            queued(images_unsealed),
            [
                (1, false, 0, None),
                (
                    2,
                    false,
                    0,
                    Some(ImageEnd::new(SealReason::ImageRetired, Some(0)))
                ),
                (2, false, 1, None),
            ]
        );
        assert_eq!(images_unsealed.released.lock().unwrap().len(), 2);
        assert_eq!(images_unsealed.changes_lost, 0);
    }

    /// karyos#1480: `Client::add_concurrent_publisher` and
    /// `Client::remove_concurrent_publisher` delegate to the existing
    /// concurrent publication path, including release failure counting when
    /// the command ring cannot take the removal.
    #[test]
    fn add_and_remove_concurrent_publisher_delegate_and_count_release_failures() {
        use crate::link::{
            Capability, ClientLink, HandOverEntry, Lease, LeaseEnd, Owner, StreamLeases,
        };
        use karyos_protocol::cnc::{MAX_RESPONSE_LENGTH, RequestId, Response};

        let mut transmitter = karyos_sys::broadcast::broadcast(4096).unwrap();
        let (producer, mut consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
        let link = Arc::new(ClientLink::new());
        let conductor = ClientConductor::new(
            Owner {
                driver: 1,
                client: 1,
            },
            producer,
            transmitter.receiver(),
            Arc::clone(&link),
            4,
        );
        let mut client = Client::with_conductor(conductor, Context::builder().build().unwrap());

        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 1,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 2,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Concurrent {
                    publishers: 2,
                    allow_non_lse: true,
                },
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut log = buffer.conductor_owned().unwrap();
        let mut sub = ClientSubscription::new(log.subscribe(Role::Required).unwrap());
        let leases = Arc::new(StreamLeases::default());

        // Grant each concurrent publisher right before requesting it, so
        // the conductor has the pending sequence when it polls the response.
        let mut grant = |sequence: u64, key: u64, registration: u64| {
            link.hold(HandOverEntry {
                key,
                capability: Capability::ConcurrentPublication {
                    inner: log.concurrent_publication().unwrap().unwrap(),
                    allow_unconnected: false,
                },
                lease: Lease::acquire(&leases, &Arc::new(LeaseEnd::default())),
                generation: None,
                publication: None,
            });
            let response = Response::PublicationReady {
                request: RequestId {
                    client: 1,
                    sequence,
                },
                registration,
                key,
            };
            let mut payload = [0u8; MAX_RESPONSE_LENGTH];
            let length = response.encode(&mut payload).unwrap();
            let _ = transmitter
                .transmit(response.type_id(), &payload[..length])
                .unwrap();
        };

        grant(1, 5, 11);
        let mut first = client
            .add_concurrent_publisher("karyos:ipc", StreamId::new(2))
            .unwrap();
        grant(2, 6, 12);
        let second = client
            .add_concurrent_publisher("karyos:ipc", StreamId::new(2))
            .unwrap();
        assert_eq!(first.lane_count(), 1);
        assert!(first.offer(b"hello").is_ok());
        let mut received = None;
        let _ = sub
            .poll(
                |bytes, _| received = Some(bytes.to_vec()),
                MessageLimit::new(1),
            )
            .unwrap();
        assert_eq!(received, Some(b"hello".to_vec()));

        // Drain the two AddConcurrentPublication commands so the ring has
        // space for the first removal.
        let mut drained = 0usize;
        while consumer.read().unwrap().is_some() {
            drained += 1;
        }
        assert_eq!(drained, 2);

        client.remove_concurrent_publisher(first);
        assert_eq!(client.publication_releases_failed(), 0);
        let mut removed = 0usize;
        while consumer.read().unwrap().is_some() {
            removed += 1;
        }
        assert_eq!(removed, 1);

        // Fill the command ring without draining so the second removal
        // cannot be enqueued and is counted as a release failure.
        while client
            .connection
            .add_network_concurrent_publication("karyos:ipc", 2, false)
            .is_ok()
        {}
        client.remove_concurrent_publisher(second);
        assert_eq!(client.publication_releases_failed(), 1);
    }

    /// karyos#1480: `Client::add_concurrent_publisher` preserves driver
    /// refusals for UDP channels (`UnsupportedChannel`) and wrong
    /// publication modes (`InvalidPublicationMode`).
    #[test]
    fn add_concurrent_publisher_preserves_udp_and_wrong_mode_refusals() {
        use crate::link::{ClientLink, Owner};
        use karyos_protocol::cnc::{MAX_RESPONSE_LENGTH, RequestId, Response};

        for (uri, code, expected) in [
            (
                "karyos:udp?endpoint=127.0.0.1:40123",
                ErrorCode::UnsupportedChannel,
                ClientError::UnsupportedChannel { detail: 0 },
            ),
            (
                "karyos:ipc",
                ErrorCode::InvalidPublicationMode,
                ClientError::Refused {
                    code: ErrorCode::InvalidPublicationMode,
                    detail: 0,
                },
            ),
        ] {
            let mut transmitter = karyos_sys::broadcast::broadcast(4096).unwrap();
            let (producer, _consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
            let link = Arc::new(ClientLink::new());
            let conductor = ClientConductor::new(
                Owner {
                    driver: 1,
                    client: 1,
                },
                producer,
                transmitter.receiver(),
                link,
                4,
            );
            let mut client = Client::with_conductor(conductor, Context::builder().build().unwrap());
            let response = Response::Error {
                request: RequestId {
                    client: 1,
                    sequence: 1,
                },
                code,
                detail: 0,
            };
            let mut payload = [0u8; MAX_RESPONSE_LENGTH];
            let length = response.encode(&mut payload).unwrap();
            let _ = transmitter
                .transmit(response.type_id(), &payload[..length])
                .unwrap();

            let err = client
                .add_concurrent_publisher(uri, StreamId::new(2))
                .unwrap_err();
            assert_eq!(err, expected);
        }
    }
}
