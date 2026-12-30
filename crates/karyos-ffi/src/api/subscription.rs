// SPDX-License-Identifier: Apache-2.0

//! Subscriptions and their poll (F4; quantstratum-docs:
//! karyos/design/ffi-gap-analysis.md §4.4, ADR-0067).
//!
//! A subscription handle wraps the facade's `Subscription` of its client's
//! connection, and records the client, whose handle closes it.
//!
//! The poll hands each message to the caller's handler from a private copy
//! owned by `karyos-ffi`, never from a term or a mapping shared with another
//! process (SPEC.md §10.2). The copy buffer is allocated when the
//! subscription is added, with the largest message it can deliver, and is
//! grown only when that grows: after an image of a larger geometry or a
//! successor mapping was adopted, never per message. Each poll adopts, sizes
//! the buffer and then polls only what it adopted
//! (`Subscription::poll_adopted`), so no message of the poll is larger than
//! the buffer: what arrives meanwhile waits for the next poll. A handle that
//! stopped at a mapping's seal gets one more round in the same call, so a
//! cutover never costs the caller an empty poll. A buffer that cannot grow
//! answers [`Status::System`] before anything of that round is delivered
//! (the count covers earlier rounds), so nothing of it is acknowledged and
//! the next poll tries again.
//!
//! The handler runs while the subscription's slot is held: a handler that
//! polls or closes its own subscription, or closes its client, gets
//! [`Status::Reentrant`]. A binding stops a poll after a failed handler with
//! the bounded poll of ADR-0067: a `limit` of 1 in a loop, and no further
//! call after a failure.

use std::sync::OnceLock;

use karyos_client::{
    ImageChange, MergeError, MessageInfo, MessageLimit, RejoiningSubscription, StreamId,
    Subscription, SubscriptionError, SubscriptionPoll,
};
use karyos_sys::log_buffer::{SealReason, SkipReason};
use karyos_sys::term_bytes::HeapTerms;

use crate::api::client::{AnyClient, Ended, with_client};
use crate::handles::{Handle, Kind, Table};
use crate::status::{Failure, Status};

/// The most subscriptions open at once (`KARYOS_MAX_SUBSCRIPTIONS`).
pub(crate) const MAX_SUBSCRIPTIONS: u32 = 4096;

/// Rounds of one poll call: one, and one more after a seal.
const ROUNDS: usize = 2;

/// A subscription over either connection.
#[derive(Debug)]
pub(crate) enum Reader {
    /// Of a client attached to a driver in another process.
    #[cfg(target_os = "linux")]
    Remote(Subscription<karyos_sys::term_bytes::SharedTerms>),
    /// Of a client over an embedded driver's conductor.
    Embedded(Subscription<HeapTerms>),
    /// A remote client's subscription that recovers its overruns from an
    /// Archive (F9b).
    #[cfg(target_os = "linux")]
    RemoteRejoining(Box<RejoiningSubscription<karyos_sys::term_bytes::SharedTerms>>),
    /// An embedded client's subscription that recovers its overruns from
    /// an Archive (F9b).
    EmbeddedRejoining(Box<RejoiningSubscription<HeapTerms>>),
}

/// Runs `$body` on the subscription of either connection, rejoining or
/// not: the four share F4's adopt, size and poll.
macro_rules! reader {
    ($reader:expr, $subscription:ident => $body:expr) => {
        match $reader {
            #[cfg(target_os = "linux")]
            Reader::Remote($subscription) => $body,
            Reader::Embedded($subscription) => $body,
            #[cfg(target_os = "linux")]
            Reader::RemoteRejoining($subscription) => $body,
            Reader::EmbeddedRejoining($subscription) => $body,
        }
    };
}

impl Reader {
    fn adopt(&mut self) {
        reader!(self, subscription => subscription.adopt());
    }

    fn max_message_length(&self) -> u32 {
        reader!(self, subscription => subscription.max_message_length())
    }

    #[expect(
        clippy::result_large_err,
        reason = "the facade's poll result, passed on as it is"
    )]
    fn poll_adopted(
        &mut self,
        handler: impl FnMut(&[u8], MessageInfo),
        limit: MessageLimit,
    ) -> Result<SubscriptionPoll, SubscriptionError> {
        reader!(self, subscription => subscription.poll_adopted(handler, limit))
    }

    /// A rejoin reads one stream: it has no images to report.
    fn next_image_change(&mut self) -> Option<ImageChange> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Remote(subscription) => subscription.next_image_change(),
            Self::Embedded(subscription) => subscription.next_image_change(),
            #[cfg(target_os = "linux")]
            Self::RemoteRejoining(_) => None,
            Self::EmbeddedRejoining(_) => None,
        }
    }

    fn image_changes_lost(&self) -> u64 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Remote(subscription) => subscription.image_changes_lost(),
            Self::Embedded(subscription) => subscription.image_changes_lost(),
            #[cfg(target_os = "linux")]
            Self::RemoteRejoining(_) => 0,
            Self::EmbeddedRejoining(_) => 0,
        }
    }

    /// The session id of the stream a `karyos:ipc` subscription reads, as
    /// its messages carry it; 0 for a network subscription, whose images
    /// each have their own. Read once, when the handle is made.
    fn stream_session_id(&self) -> i32 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Remote(subscription) => subscription.stream_session_id().unwrap_or(0),
            Self::Embedded(subscription) => subscription.stream_session_id().unwrap_or(0),
            #[cfg(target_os = "linux")]
            Self::RemoteRejoining(rejoining) => rejoining.source().session_id,
            Self::EmbeddedRejoining(rejoining) => rejoining.source().session_id,
        }
    }

    /// Whether it reads the images of a network subscription; a rejoin
    /// never does.
    fn is_network(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Remote(subscription) => subscription.registration().is_some(),
            Self::Embedded(subscription) => subscription.registration().is_some(),
            #[cfg(target_os = "linux")]
            Self::RemoteRejoining(_) => false,
            Self::EmbeddedRejoining(_) => false,
        }
    }

    /// Whether it recovers a gap, and its last merge failure; `None` for a
    /// subscription that does not rejoin.
    fn rejoin_state(&self) -> Option<(bool, Option<MergeError>)> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Remote(_) => None,
            Self::Embedded(_) => None,
            #[cfg(target_os = "linux")]
            Self::RemoteRejoining(rejoining) => {
                Some((rejoining.is_recovering(), rejoining.merge_failure()))
            }
            Self::EmbeddedRejoining(rejoining) => {
                Some((rejoining.is_recovering(), rejoining.merge_failure()))
            }
        }
    }
}

/// The status a poll's stop gives a stream subscription (F7b), which every
/// later poll gives again, as the facade reports these stops again:
///
/// | Stop | Status |
/// | --- | --- |
/// | its rejoin policy closed it (`closed_by_overrun`) | `ClosedByOverrun` |
/// | the stream's seal reached (`closed`) | `Closed` |
/// | revoked with its client's loss (`revoked`) | `Closed` |
/// | an overrun it rejoined after, an abort or a skip | none (`Ok`): the next poll goes on |
///
/// A network subscription's stops are its images': one image's end does not
/// end the subscription, whose image changes report it, so they give none.
/// That is so for each lane of a subscription of every lane as for lane 0
/// (karyos#1433): a lane's end and a lane's join loss are image changes
/// that name the lane, and an overrun the reader rejoined after or a
/// skipped range answers `Ok` and is reported to C by nothing but the jump
/// in that lane's positions.
///
/// A subscription of every lane of a `karyos:ipc` stream (karyos#1433)
/// reports one lane's stop with that lane: the other lanes go on, so it
/// gives none, and the lane's end is an image change of image 0. Once
/// every lane has ended the stop is the subscription's own, lane 0's,
/// with no lane, and gives its status as a stream subscription's does.
fn stop_status(poll: &SubscriptionPoll, network: bool) -> Option<Status> {
    let stop = poll.stopped.as_ref()?;
    if !network && stop.lane.is_some() {
        return None;
    }
    summary_status(&stop.summary, network)
}

/// [`stop_status`], of the summary of the poll's stop.
fn summary_status(summary: &karyos_client::PollSummary, network: bool) -> Option<Status> {
    if network {
        return None;
    }
    if summary.closed_by_overrun.is_some() {
        Some(Status::ClosedByOverrun)
    } else if summary.closed.is_some() || summary.revoked.is_some() {
        Some(Status::Closed)
    } else {
        None
    }
}

/// How a stream subscription ended, as its poll saw it (F9c): the poll that
/// answered `Closed` or `ClosedByOverrun` records it. A network
/// subscription outlives its images, whose ends its image changes report,
/// so it records none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The stream sealed at `position`, for `reason`.
    Sealed {
        /// Why.
        reason: SealReason,
        /// The seal's position.
        position: u64,
    },
    /// Revoked with its client's loss, at its read position.
    Revoked {
        /// The read position.
        position: u64,
    },
    /// Closed by its rejoin policy after an overrun, from the first
    /// position not delivered.
    ClosedByOverrun {
        /// The first position not delivered.
        position: u64,
    },
}

/// The end a stopped poll reports, for a stream subscription.
fn end_of(poll: &SubscriptionPoll, network: bool) -> Option<End> {
    let stop = poll.stopped.as_ref()?;
    // One lane's stop of a subscription of every lane is not its end.
    if network || stop.lane.is_some() {
        return None;
    }
    summary_end(&stop.summary)
}

/// The end one lane of a `karyos:ipc` subscription of every lane reports
/// in a stopped poll, with the lane: what [`end_of`] gives of a
/// subscription of lane 0, so the lane's record carries the reason and
/// the position lane 0's end state would (sealed, revoked, or closed by
/// its rejoin policy).
fn lane_end_of(poll: &SubscriptionPoll, network: bool) -> Option<(usize, End)> {
    let stop = poll.stopped.as_ref()?;
    if network {
        return None;
    }
    let lane = usize::from(stop.lane?.get());
    Some((lane, summary_end(&stop.summary)?))
}

/// The end a stop's summary reports, if it reports one.
fn summary_end(summary: &karyos_client::PollSummary) -> Option<End> {
    if let Some(overrun) = summary.closed_by_overrun {
        Some(End::ClosedByOverrun {
            position: overrun.from,
        })
    } else if let Some(position) = summary.closed {
        Some(End::Sealed {
            reason: summary.close_reason.unwrap_or(SealReason::Unspecified),
            position,
        })
    } else {
        summary.revoked.map(|position| End::Revoked { position })
    }
}

/// What a poll reported once, for `karyos_subscription_poll_with`
/// (karyos#1455): an overrun, a skipped range or an aborted block of one
/// lane, which the client's poll ends at. The poll that follows reads on
/// after it, so it is told once, by the call that met it, or never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Report {
    /// What it reports.
    pub(crate) kind: ReportKind,
    /// The lane it is of.
    pub(crate) lane: u8,
    /// The session id of the image, or of a `karyos:ipc` subscription's
    /// stream.
    pub(crate) session_id: i32,
    /// The image's attach id, as its image changes carry it; 0 for a
    /// `karyos:ipc` subscription, which has no image.
    pub(crate) image_id: u64,
    /// The first position not delivered.
    pub(crate) from: u64,
    /// The end of the range known not delivered.
    pub(crate) to: u64,
    /// The position delivery goes on from.
    pub(crate) resume: u64,
}

/// What a [`Report`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportKind {
    /// An overrun, with what the rejoin policy did after it.
    Overrun(Option<karyos_client::RejoinOutcome>),
    /// A range of an image that delivers no message, and why.
    Skipped(SkipReason),
    /// A block its publisher claimed and aborted: no message is lost.
    Aborted,
}

/// What `stop` reports once, if it does: its summary's overrun, skipped
/// range or aborted block, in that order (a poll stops at the first, so a
/// summary holds one), or else the gap of a recovery that fell back. A
/// stop that is only an end (a seal, a revocation,
/// a subscription already closed by its rejoin policy) reports none: an
/// end has its own channels. `stream_session` names the stream of a
/// `karyos:ipc` subscription, whose stops name no session.
fn report_of(stop: &karyos_client::ImageStop, stream_session: i32) -> Option<Report> {
    // A recovery from the Archive that failed: its first report, with
    // `Replaying`, lost nothing yet; this is the gap its secondary policy
    // was applied to, carried by that poll's stop alone.
    let fallen_back = || {
        stop.fallen_back.map(|gap| {
            (
                ReportKind::Overrun(stop.summary.rejoin),
                gap.from,
                gap.lost_to,
                gap.resume,
            )
        })
    };
    let (kind, from, to, resume) = gap_of(&stop.summary).or_else(fallen_back)?;
    Some(Report {
        kind,
        lane: stop.lane.map_or(0, karyos_sys::frame::Lane::get),
        session_id: stop.session_id.unwrap_or(stream_session),
        image_id: stop.image_id.unwrap_or(0),
        from,
        to,
        resume,
    })
}

/// The kind and the range `[from, to)` of what `summary` reports once,
/// and where delivery goes on.
fn gap_of(summary: &karyos_client::PollSummary) -> Option<(ReportKind, u64, u64, u64)> {
    if let Some(overrun) = summary.overrun {
        return Some((
            ReportKind::Overrun(summary.rejoin),
            overrun.from,
            overrun.lost_to,
            overrun.resume,
        ));
    }
    // A range inside a stream never passes the end of the positions; one
    // that did would be reported empty.
    let end =
        |position: u64, extent: u32| position.checked_add(u64::from(extent)).unwrap_or(position);
    if let Some(skipped) = summary.skipped {
        let to = end(skipped.position, skipped.extent);
        return Some((
            ReportKind::Skipped(skipped.reason),
            skipped.position,
            to,
            to,
        ));
    }
    summary.aborted.map(|aborted| {
        let to = end(aborted.position, aborted.extent);
        (ReportKind::Aborted, aborted.position, to, to)
    })
}

/// A subscription handle's object.
#[derive(Debug)]
pub(crate) struct Entry {
    /// The client handle it belongs to.
    client: Handle,
    /// Its client's embedded driver's state, if the C ABI created it: the
    /// subscription follows its failure and its close
    /// (`crate::api::driver::DriverState::usable`), with no lock.
    driver: Option<crate::api::driver::DriverState>,
    reader: Reader,
    /// The private copy each message is handed from; its length is the
    /// largest message the subscription delivered or can deliver.
    copy: Vec<u8>,
    /// How it ended, once a poll saw it end (F9c).
    end: Option<End>,
    /// How each lane of a `karyos:ipc` subscription of every lane ended,
    /// once a poll saw it end: what the lane's image change carries
    /// ([`next_image_change`]). All `None` for any other subscription.
    lane_ends: [Option<End>; LANES],
    /// The session id of a `karyos:ipc` subscription's stream, for its
    /// reports ([`Report`]); 0 for a network subscription.
    session_id: i32,
}

/// The lanes a stream can have.
const LANES: usize = 4;

const _: () = assert!(karyos_sys::frame::Lane::COUNT == 4);

impl Entry {
    /// Releases the subscription to `client`.
    pub(crate) fn release(self, client: &mut AnyClient) {
        client.remove_subscription(self.reader);
    }
}

/// The table of subscriptions, allocated on first use.
pub(crate) fn table() -> &'static Table<Entry> {
    static SUBSCRIPTIONS: OnceLock<Table<Entry>> = OnceLock::new();
    SUBSCRIPTIONS.get_or_init(|| Table::new(Kind::Subscription, MAX_SUBSCRIPTIONS))
}

#[cfg(test)]
thread_local! {
    /// Makes every growth of a copy on this thread fail, as a refused
    /// allocation (tests).
    pub(crate) static REFUSE_GROWTH: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// Makes the poll panic while it hands a message over, with the
    /// subscription held (tests of the poison).
    pub(crate) static PANIC_IN_POLL: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Grows `copy` to `length` bytes without reallocating twice; never
/// shrinks it.
fn fit(copy: &mut Vec<u8>, length: u32) -> Result<(), Status> {
    let length = usize::try_from(length).map_err(|_| Status::System)?;
    let Some(extra) = length.checked_sub(copy.len()).filter(|extra| *extra > 0) else {
        return Ok(());
    };
    #[cfg(test)]
    if REFUSE_GROWTH.with(core::cell::Cell::get) {
        return Err(Status::System);
    }
    copy.try_reserve_exact(extra).map_err(|_| Status::System)?;
    copy.resize(length, 0);
    Ok(())
}

/// Adds the subscription of `stream_id` on `uri` to `client`, with its
/// copy buffer.
///
/// # Errors
///
/// The client's handle and control call failures, [`Status::System`] when
/// the copy buffer cannot be allocated, and [`Status::HandlesExhausted`],
/// with the subscription released.
pub(crate) fn add(client: Handle, uri: &str, stream_id: i32) -> Result<Handle, Failure> {
    add_with(
        client,
        uri,
        stream_id,
        karyos_client::SubscriptionOptions::default(),
    )
}

/// A rejoin from an Archive handle (`KARYOS_REJOIN_ARCHIVE`, F9b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArchiveRejoin {
    /// The Archive handle, of the same client.
    pub(crate) archive: Handle,
    /// The rejoin's requester id; 0 for the library's.
    pub(crate) client_id: u64,
    /// The stream replays are asked onto.
    pub(crate) replay_stream_id: i32,
    /// Whether a failed merge closes the subscription, rather than
    /// rejoining at the head.
    pub(crate) close_on_failure: bool,
}

/// As [`add`], with the reader's role and rejoin policy.
///
/// # Errors
///
/// As [`add`]; [`Status::InvalidArgument`] for options the channel cannot
/// take (`ClientError::InvalidOptions`).
pub(crate) fn add_with(
    client: Handle,
    uri: &str,
    stream_id: i32,
    options: karyos_client::SubscriptionOptions,
) -> Result<Handle, Failure> {
    add_rejoining(client, uri, stream_id, options, None)
}

/// As [`add_with`], and with `rejoin`, a subscription that recovers its
/// overruns from an Archive (F9b): the Archive handle lends its streams
/// and an id; the rejoin takes its own connection, which the
/// subscription owns. On failure nothing stays open.
///
/// # Errors
///
/// As [`add_with`]; [`crate::api::archive::rejoin_source`]'s and
/// [`AnyClient::rejoin`]'s failures.
pub(crate) fn add_rejoining(
    client: Handle,
    uri: &str,
    stream_id: i32,
    options: karyos_client::SubscriptionOptions,
    rejoin: Option<ArchiveRejoin>,
) -> Result<Handle, Failure> {
    with_client(client, |entry| {
        entry.usable()?;
        let source = match rejoin {
            Some(rejoin) => Some(crate::api::archive::rejoin_source(
                rejoin.archive,
                client,
                rejoin.client_id,
            )?),
            None => None,
        };
        let mut reader =
            entry
                .client
                .add_subscription_with(uri, StreamId::new(stream_id), options)?;
        if let (Some(rejoin), Some(source)) = (rejoin, source) {
            let secondary = if rejoin.close_on_failure {
                karyos_client::Secondary::Close
            } else {
                karyos_client::Secondary::RejoinAtHead
            };
            reader = entry
                .client
                .rejoin(reader, source, rejoin.replay_stream_id, secondary)?;
        }
        insert(entry, client, reader)
    })?
}

/// As [`add_with`], a network subscription whose images name the receiver
/// `identity` (owner item 7, karyos#637).
///
/// # Errors
///
/// As [`add_with`].
pub(crate) fn add_as(
    client: Handle,
    uri: &str,
    stream_id: i32,
    options: karyos_client::SubscriptionOptions,
    identity: karyos_client::ReceiverIdentity,
) -> Result<Handle, Failure> {
    with_client(client, |entry| {
        entry.usable()?;
        let reader =
            entry
                .client
                .add_subscription_as(uri, StreamId::new(stream_id), options, identity)?;
        insert(entry, client, reader)
    })?
}

/// Inserts `reader` of `client` (its `entry`) as a subscription handle, with
/// its copy buffer; on failure the reader is released.
fn insert(
    entry: &mut crate::api::client::ClientEntry,
    client: Handle,
    reader: Reader,
) -> Result<Handle, Failure> {
    let mut copy = Vec::new();
    if let Err(status) = fit(&mut copy, reader.max_message_length()) {
        entry.client.remove_subscription(reader);
        return Err(status.into());
    }
    // Read once, here: a cutover's successor is the same stream under a
    // new geometry, whose session id is its predecessor's (the driver's
    // `prepare_cutover` changes the term length and the spare slots
    // alone, which its test
    // `a_successor_keeps_its_streams_session_and_stream_ids` holds), so
    // what each message reads from its buffer and this agree for the
    // handle's life; and a subscription closed by its rejoin policy holds
    // no mapping to read it from when its poll reports the overrun.
    let session_id = reader.stream_session_id();
    let subscription = Entry {
        client,
        driver: entry.driver.clone(),
        reader,
        copy,
        end: None,
        lane_ends: [None; LANES],
        session_id,
    };
    match table().insert_or_return(subscription) {
        Ok(handle) => {
            entry.subscriptions.push(handle);
            Ok(handle)
        }
        Err((status, subscription)) => {
            subscription.release(&mut entry.client);
            Err(status.into())
        }
    }
}

/// Adds the subscription of the replay target at `stream_id` and
/// `session_id` to `client` (F9c): `Status::NotConnected` until a poll of
/// the client has the target's grant, then a stream subscription like any
/// other. One target is asked for at a time per client: asking for another
/// withdraws the one asked for before.
///
/// # Errors
///
/// [`Status::NotConnected`] until the grant; the client's handle failures,
/// [`Status::System`] when the copy buffer cannot be allocated, and
/// [`Status::HandlesExhausted`], with the subscription released.
pub(crate) fn add_replay(
    client: Handle,
    stream_id: i32,
    session_id: i32,
) -> Result<Handle, Failure> {
    with_client(client, |entry| {
        entry.usable()?;
        let reader = entry
            .client
            .replay_target(&mut entry.replay_target, stream_id, session_id)
            .ok_or(Status::NotConnected)?;
        insert(entry, client, reader)
    })?
}

/// Delivers at most `limit` messages of `subscription` to `handler`, each
/// from the private copy, and returns how many it delivered.
///
/// # Errors
///
/// The handle's failures, [`Status::System`] when the copy cannot grow
/// (nothing delivered by that round), and a failed poll's status with the
/// messages delivered before it.
pub(crate) fn poll(
    subscription: Handle,
    limit: u32,
    handler: &mut dyn FnMut(&[u8], &MessageInfo),
) -> Result<u32, (Failure, u32)> {
    poll_reporting(subscription, limit, handler, None)
}

/// [`poll`], which with a `report` also writes through it what the call
/// reported once ([`Report`]), or `None`, and ends at it: the report
/// follows the messages the call delivered and precedes every message of
/// a later call. Without one it is [`poll`], which drops what is reported
/// once, as before karyos#1455.
///
/// # Errors
///
/// As [`poll`]. A poll that ends a `karyos:ipc` subscription by its
/// rejoin policy fails with its status and still writes the overrun's
/// report.
pub(crate) fn poll_reporting(
    subscription: Handle,
    limit: u32,
    handler: &mut dyn FnMut(&[u8], &MessageInfo),
    mut report: Option<&mut Option<Report>>,
) -> Result<u32, (Failure, u32)> {
    table()
        .with(subscription, |entry| {
            if let Some(driver) = &entry.driver {
                driver
                    .usable()
                    .map_err(|status| (Failure::from(status), 0))?;
            }
            let Entry {
                reader,
                copy,
                end,
                lane_ends,
                session_id,
                ..
            } = entry;
            let mut delivered = 0u32;
            for _ in 0..ROUNDS {
                let Some(remaining) = limit.checked_sub(delivered).filter(|left| *left > 0) else {
                    break;
                };
                // What it adopts is what this round may deliver: the copy
                // fits its largest message before anything is delivered.
                reader.adopt();
                fit(copy, reader.max_message_length())
                    .map_err(|status| (Failure::from(status), delivered))?;
                // Messages handed over, and whether one did not fit: the
                // adoption above makes that impossible, so a miss is a
                // broken invariant, reported rather than acknowledged
                // silently.
                let (mut handed, mut missed) = (0u32, false);
                let polled = reader.poll_adopted(
                    |bytes, info| {
                        #[cfg(test)]
                        if PANIC_IN_POLL.with(core::cell::Cell::get) {
                            std::panic::resume_unwind(Box::new("a panic in the poll"));
                        }
                        debug_assert!(bytes.len() <= copy.len(), "a message past the copy");
                        if let Some(copied) = copy.get_mut(..bytes.len()) {
                            copied.copy_from_slice(bytes);
                            handler(copied, &info);
                            // At most `limit` messages: never past a u32.
                            if let Some(next) = handed.checked_add(1) {
                                handed = next;
                            }
                        } else {
                            missed = true;
                        }
                    },
                    MessageLimit::new(remaining),
                );
                if missed {
                    let delivered = delivered.checked_add(handed).unwrap_or(limit);
                    return Err((Failure::from(Status::Internal), delivered));
                }
                match polled {
                    Ok(poll) => {
                        delivered = delivered.checked_add(poll.delivered).unwrap_or(limit);
                        // One lane's end: kept for the lane's image change.
                        if let Some((lane, ended)) = lane_end_of(&poll, reader.is_network())
                            && let Some(slot) = lane_ends.get_mut(lane)
                        {
                            *slot = Some(ended);
                        }
                        // What this poll reported once is the caller's,
                        // and ends the call: a second round could report
                        // again, and this report would be lost.
                        let reported = match report.as_deref_mut() {
                            Some(out) => {
                                *out = poll
                                    .stopped
                                    .as_ref()
                                    .and_then(|stop| report_of(stop, *session_id));
                                out.is_some()
                            }
                            None => false,
                        };
                        if let Some(status) = stop_status(&poll, reader.is_network()) {
                            if end.is_none() {
                                *end = end_of(&poll, reader.is_network());
                            }
                            return Err((Failure::from(status), delivered));
                        }
                        if reported || !poll.stopped_at_seal {
                            break;
                        }
                    }
                    Err(error) => {
                        let before = match &error {
                            SubscriptionError::Poll { delivered, .. } => *delivered,
                            _ => 0,
                        };
                        let delivered = delivered.checked_add(before).unwrap_or(limit);
                        return Err((Failure::from(&error), delivered));
                    }
                }
            }
            Ok(delivered)
        })
        .map_err(|status| (Failure::from(status), 0))?
}

/// The next image change of `subscription`, if one is queued. The end of
/// one lane of a `karyos:ipc` subscription of every lane (a change of
/// image 0) comes with the end its poll saw, which names what a seal does
/// not: a lane revoked, or closed by its rejoin policy.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn next_image_change(
    subscription: Handle,
) -> Result<Option<(ImageChange, Option<End>)>, Status> {
    table().with(subscription, |entry| {
        let change = entry.reader.next_image_change()?;
        let lane_end = if entry.reader.is_network() || change.image_id != 0 || change.available {
            None
        } else {
            entry
                .lane_ends
                .get(usize::from(change.lane.get()))
                .copied()
                .flatten()
        };
        Some((change, lane_end))
    })
}

/// Whether the network subscription `subscription` had its receive endpoint
/// fail for good (karyos#1571): `true` once every path's endpoint is gone,
/// `false` while none has, after a lap until the driver answers, or with a
/// driver of ABI 0.1.10 or earlier.
///
/// # Errors
///
/// The handle's failures, its client's included.
pub(crate) fn network_endpoint_failed(subscription: Handle) -> Result<bool, Status> {
    let (client, registration) = table().with(subscription, |entry| {
        let registration = match &entry.reader {
            #[cfg(target_os = "linux")]
            Reader::Remote(s) => s.registration(),
            Reader::Embedded(s) => s.registration(),
            #[cfg(target_os = "linux")]
            Reader::RemoteRejoining(_) => None,
            Reader::EmbeddedRejoining(_) => None,
        };
        (entry.client, registration)
    })?;
    let Some(registration) = registration else {
        return Ok(false);
    };
    crate::api::client::with_client(client, |entry| {
        entry
            .client
            .network_subscription_endpoint_failed(registration)
    })
}

/// The image changes `subscription` dropped from its full queue.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn image_changes_lost(subscription: Handle) -> Result<u64, Status> {
    table().with(subscription, |entry| entry.reader.image_changes_lost())
}

/// How `subscription` ended, once a poll saw it end (F9c): `None` while it
/// has not, and always for a network subscription.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn end(subscription: Handle) -> Result<Option<End>, Status> {
    table().with(subscription, |entry| entry.end)
}

/// Whether `subscription` recovers a gap, and its last merge failure;
/// `None` for one that does not rejoin (F9b).
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn rejoin_state(
    subscription: Handle,
) -> Result<Option<(bool, Option<MergeError>)>, Status> {
    table().with(subscription, |entry| entry.reader.rejoin_state())
}

/// Empties `subscription`'s copy buffer, so its next poll grows it (tests).
#[cfg(test)]
pub(crate) fn empty_copy(subscription: Handle) {
    let _ = table().with(subscription, |entry| {
        entry.copy = Vec::new();
    });
}

/// The length of `subscription`'s copy buffer (tests).
#[cfg(test)]
pub(crate) fn copy_length(subscription: Handle) -> Option<usize> {
    table().with(subscription, |entry| entry.copy.len()).ok()
}

/// Closes `subscription` ([`crate::api::client::close_child`]).
///
/// # Errors
///
/// The handle's failures, its client's included.
pub(crate) fn close(subscription: Handle) -> Result<(), Status> {
    // A poisoned handle is closed too, and released like any other: its client,
    // written at the add and never changed, is read regardless
    // (`Table::read_even_poisoned`); the table hands the poisoned object over,
    // and it is released to the client (`remove_subscription`). What a release
    // touches cannot be left invalid by a panic inside a call: at worst it
    // releases what that call left half-done, as a drop would.
    let client = table().read_even_poisoned(subscription, |entry| entry.client)?;
    crate::api::client::close_child(client, table(), subscription, |handle, entry| {
        Ended::Subscription(handle, Box::new(entry))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The copy only grows, and to the exact length asked.
    #[test]
    fn the_copy_grows_to_the_largest_message_and_never_shrinks() {
        let mut copy = Vec::new();
        fit(&mut copy, 16).unwrap();
        assert_eq!(copy.len(), 16);
        fit(&mut copy, 8).unwrap();
        assert_eq!(copy.len(), 16);
        fit(&mut copy, 64).unwrap();
        assert_eq!(copy.len(), 64);
    }

    /// karyos#1433: what a poll answers for the stop of an image of a
    /// network subscription, lane 0's as any lane's: nothing, `KARYOS_OK`,
    /// for an overrun the reader rejoined after, for a close by the rejoin
    /// policy and for the image's seal. The image changes report an end
    /// and a join loss with their lane; a rejoined overrun is reported by
    /// `karyos_subscription_poll_with` alone (karyos#1455). A stream
    /// subscription's end is a status.
    #[test]
    fn a_network_subscriptions_stop_gives_no_status() {
        let with = |set: fn(&mut karyos_client::PollSummary)| {
            let mut summary = karyos_client::PollSummary::default();
            set(&mut summary);
            summary
        };
        let rejoined =
            with(|summary| summary.overrun = Some(karyos_client::Overrun::new(0, 64, 128)));
        let closed_by_overrun = with(|summary| {
            summary.closed_by_overrun = Some(karyos_client::Overrun::new(0, 64, 128));
        });
        let sealed = with(|summary| summary.closed = Some(64));
        let code = |summary, network| summary_status(summary, network).map(Status::code);
        for summary in [&rejoined, &closed_by_overrun, &sealed] {
            assert_eq!(code(summary, true), None);
        }
        assert_eq!(code(&rejoined, false), None);
        assert_eq!(
            code(&closed_by_overrun, false),
            Some(Status::ClosedByOverrun.code())
        );
        assert_eq!(code(&sealed, false), Some(Status::Closed.code()));
    }

    /// karyos#1455: what a summary reports once, by kind, with its range
    /// and where delivery goes on. A skipped range and an aborted block
    /// end where their extent ends, and delivery goes on from there; an
    /// overrun comes first and carries its own three positions. A summary
    /// that only ends (a seal, a close by the rejoin policy) reports none.
    #[test]
    fn a_summary_reports_its_overrun_its_skipped_range_or_its_aborted_block() {
        use karyos_client::{Aborted, Overrun, PollSummary, RejoinOutcome, SkipReason, Skipped};

        let with = |set: fn(&mut PollSummary)| {
            let mut summary = PollSummary::default();
            set(&mut summary);
            summary
        };
        let skipped = with(|summary| {
            summary.skipped = Some(Skipped::new(4096, 160, SkipReason::Interrupted));
        });
        assert_eq!(
            gap_of(&skipped),
            Some((
                ReportKind::Skipped(SkipReason::Interrupted),
                4096,
                4256,
                4256
            ))
        );
        let aborted = with(|summary| summary.aborted = Some(Aborted::new(640, 96)));
        assert_eq!(gap_of(&aborted), Some((ReportKind::Aborted, 640, 736, 736)));
        let overrun = with(|summary| {
            summary.overrun = Some(Overrun::new(64, 128, 256));
            summary.rejoin = Some(RejoinOutcome::ResumedAtHead);
            summary.skipped = Some(Skipped::new(4096, 160, SkipReason::Orphan));
            summary.aborted = Some(Aborted::new(640, 96));
        });
        assert_eq!(
            gap_of(&overrun),
            Some((
                ReportKind::Overrun(Some(RejoinOutcome::ResumedAtHead)),
                64,
                128,
                256
            ))
        );
        let both = with(|summary| {
            summary.skipped = Some(Skipped::new(4096, 160, SkipReason::Orphan));
            summary.aborted = Some(Aborted::new(640, 96));
        });
        assert_eq!(
            gap_of(&both),
            Some((ReportKind::Skipped(SkipReason::Orphan), 4096, 4256, 4256))
        );
        // A range that would pass the end of the positions is reported
        // empty, never wrapped.
        let last = with(|summary| {
            summary.skipped = Some(Skipped::new(u64::MAX, 8, SkipReason::MissingEnd));
        });
        assert_eq!(
            gap_of(&last),
            Some((
                ReportKind::Skipped(SkipReason::MissingEnd),
                u64::MAX,
                u64::MAX,
                u64::MAX
            ))
        );
        let sealed = with(|summary| summary.closed = Some(64));
        let closed = with(|summary| summary.closed_by_overrun = Some(Overrun::new(0, 64, 128)));
        assert_eq!((gap_of(&sealed), gap_of(&closed)), (None, None));
        assert_eq!(gap_of(&PollSummary::default()), None);
    }
}
