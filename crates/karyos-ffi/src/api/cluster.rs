// SPDX-License-Identifier: Apache-2.0

//! The Cluster client over the C ABI (F10, karyos#698; quantstratum-docs:
//! karyos/SPEC.md §9, karyos/design/ffi-gap-analysis.md; owner decisions
//! 2026-10-21, items 37, 44 and 48).
//!
//! A Cluster client handle holds `karyos_cluster::client::ClusterClient`,
//! the client's failover state, which is transport neutral: the caller
//! sends what a submit, a retry or a [`Kind::Resend`] event names, and
//! feeds the handle what its transport received (a registration, an
//! answer, a leader announcement, a timeout). The handle follows leader
//! and generation changes and reports them, never hides them: a redirect
//! is a [`Kind::Resend`] of the same request to the new leader, and each
//! feed that moves the generation or the leader queues a
//! [`Kind::GenerationChanged`] or [`Kind::LeaderChanged`] after the events
//! of the feed itself.
//!
//! - **Unknown outcomes** (item 44). A request whose outcome is unknown is
//!   reported [`Kind::Unknown`] and is never sent again by the handle: only
//!   the caller's retry sends it.
//! - **Typed outcomes** (item 35's deduplicated retry row, item 37). Every
//!   outcome of the deduplication reaches the caller as an event with its
//!   own status, the advertised bound it hit in its value:
//!   `KARYOS_E_WINDOW_FULL` with the window, `KARYOS_E_REPLY_TOO_LARGE`
//!   with the reply bytes, `KARYOS_E_SESSION_EXPIRED` with the TTL. The
//!   bounds themselves are read with [`bounds`].
//! - **Bounded events.** The events wait in a queue reserved at open and
//!   again at registration, for the window the cluster advertised; nothing
//!   after a registration allocates. A feed that could report more events
//!   than the queue has room for is refused with
//!   [`Status::TooManyPending`] before anything changes: poll, then feed
//!   it again.

use std::sync::OnceLock;

use karyos_cluster::client::{
    Accepted, Answer, ClusterClient, Delivery, Event, Key, RegisterError, Reply, Send, Stamp,
    SubmitError,
};
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::dedup::{DedupConfig, Registered};

use crate::handles::{Handle, Kind as HandleKind, Table};

mod queue;

use crate::status::{Failure, Status};
#[cfg(test)]
pub(crate) use queue::QUEUE_STEPS;
use queue::Queue;

/// The most Cluster clients open at once (`KARYOS_MAX_CLUSTER_CLIENTS`).
pub(crate) const MAX_CLUSTER_CLIENTS: u32 = 64;

/// The largest window a registration may advertise
/// (`KARYOS_CLUSTER_MAX_WINDOW`): the client reserves its outstanding
/// requests and its events for it, so a larger one is refused rather than
/// reserved.
pub(crate) const MAX_WINDOW: u32 = 65_536;

/// The events a feed reports at most beyond one per outstanding request:
/// a resend or an expiry, a generation change and a leader change.
const EXTRA_EVENTS: usize = 3;

/// What an event reports (`KARYOS_CLUSTER_EVENT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A request has its outcome.
    Completed,
    /// Send this request again, to the leader a redirect named.
    Resend,
    /// A request's outcome is unknown; it is not sent again unless the
    /// caller retries it.
    Unknown,
    /// The session expired; register again.
    Expired,
    /// An answer or announcement of a generation below the highest seen.
    StaleGeneration,
    /// An answer or announcement of a cluster the client does not accept.
    ForeignCluster,
    /// The cluster refused a request for a full window.
    Busy,
    /// The cluster refused a request for coming before another.
    OutOfOrder,
    /// A request was not taken and no leader is known.
    NoLeader,
    /// The generation the client follows moved up.
    GenerationChanged,
    /// The leader the client sends to changed.
    LeaderChanged,
}

/// The reply a request completed with (`KARYOS_CLUSTER_REPLY_*`), for a
/// [`Kind::Completed`] event, or the answer a caller feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyKind {
    /// Applied now.
    Applied,
    /// Applied before: its kept reply.
    Retained,
    /// Applied before; its reply is gone.
    Duplicate,
    /// Applied once; its reply did not fit the advertised reply bytes.
    ReplyTooLarge,
    /// The session expired.
    SessionExpired,
    /// The window is full.
    WindowFull,
    /// The identity applied before with another command.
    PayloadMismatch,
    /// Past the sequence the session expects (`value`: the expected one).
    OutOfOrder,
    /// Not the leader; the one it knows is `value`.
    Redirect,
    /// Not the leader, and no leader is known.
    RedirectNoLeader,
    /// The server cannot tell whether it applied the request (it stopped
    /// leading after taking it): the client reports it unknown and does
    /// not send it again.
    Unknown,
}

/// One event, flat, as the C ABI hands it over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record {
    /// What it reports.
    pub(crate) kind: Kind,
    /// Its status: `Ok`, or the typed outcome.
    pub(crate) status: Status,
    /// The completed reply, for [`Kind::Completed`].
    pub(crate) reply: Option<ReplyKind>,
    /// The client's identity.
    pub(crate) client: u64,
    /// The session's epoch, when the event names one.
    pub(crate) epoch: u64,
    /// The request's sequence, when the event names one.
    pub(crate) sequence: u64,
    /// The event's value: the bound hit, the expected sequence, the
    /// highest generation, or the previous generation.
    pub(crate) value: u64,
    /// The generation it names: the stale one, or the new one.
    pub(crate) generation: u64,
    /// The server to send to (a resend, a leader change), when known.
    pub(crate) to: Option<u64>,
    /// A resend's attempt.
    pub(crate) attempt: u32,
    /// A resend's lowest unanswered sequence.
    pub(crate) lowest_unanswered: u64,
    /// A resend's cluster identity, or the foreign one received.
    pub(crate) cluster: [u8; 32],
    /// A resend's send as the client made it, its session incarnation
    /// included, which the C event does not carry: what tells the exact
    /// live attempt apart from one of an earlier session under the same
    /// epoch, sequence and attempt.
    pub(crate) resend: Option<Send>,
}

impl Record {
    /// An event of `kind` with `status` and nothing else.
    const fn of(kind: Kind, status: Status, client: u64) -> Self {
        Self {
            kind,
            status,
            reply: None,
            client,
            epoch: 0,
            sequence: 0,
            value: 0,
            generation: 0,
            to: None,
            attempt: 0,
            lowest_unanswered: 0,
            cluster: [0; 32],
            resend: None,
        }
    }
}

/// The options of a Cluster client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Options {
    /// Its stable identity.
    pub(crate) client_id: u64,
    /// The leader it sends to first, if known.
    pub(crate) leader: Option<u64>,
    /// The cluster identities it accepts.
    pub(crate) primary: [u8; 32],
    /// Its standby's, if any.
    pub(crate) standby: Option<[u8; 32]>,
}

/// A request to send, as a submit or a retry returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sent {
    /// The server.
    pub(crate) to: u64,
    /// The client's identity.
    pub(crate) client: u64,
    /// The session's epoch.
    pub(crate) epoch: u64,
    /// The request's sequence.
    pub(crate) sequence: u64,
    /// The client's lowest unanswered sequence.
    pub(crate) lowest_unanswered: u64,
    /// The attempt.
    pub(crate) attempt: u32,
    /// The cluster identity it is for.
    pub(crate) cluster: [u8; 32],
}

impl From<Send> for Sent {
    fn from(send: Send) -> Self {
        Self {
            to: send.to,
            client: send.request.client,
            epoch: send.request.epoch,
            sequence: send.request.sequence,
            lowest_unanswered: send.request.lowest_unanswered,
            attempt: send.key.attempt,
            cluster: send.cluster.0,
        }
    }
}

/// The bounds a registration advertised (`karyos_cluster_bounds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bounds {
    /// Live sessions at most (`S`).
    pub(crate) sessions: u32,
    /// Requests outstanding per session (`K`).
    pub(crate) window: u32,
    /// Bytes per reply (`R`).
    pub(crate) response_bytes: u32,
    /// Session expiry in log-time nanoseconds.
    pub(crate) ttl_ns: u64,
}

impl Bounds {
    fn of(config: DedupConfig) -> Self {
        Self {
            sessions: config.sessions,
            window: config.window,
            response_bytes: config.response_bytes,
            ttl_ns: config.ttl,
        }
    }

    fn config(self) -> DedupConfig {
        DedupConfig::default()
            .with_sessions(self.sessions)
            .with_window(self.window)
            .with_response_bytes(self.response_bytes)
            .with_ttl(self.ttl_ns)
    }
}

/// A Cluster client handle's object.
pub(crate) struct Entry {
    client: ClusterClient,
    id: u64,
    /// The session held, which the client does not expose.
    epoch: Option<u64>,
    /// The events not yet polled, oldest first; never grown past the room
    /// a feed checked. A request's queued resend leaves it directly when
    /// a feed or a retry settles, overtakes or makes unknown that request
    /// ([`queue`]), so a poll hands over every entry it visits.
    events: Queue,
}

/// The events a client reserves room for before its first registration:
/// a refusal and the changes a leader announcement reports.
const UNREGISTERED_EVENTS: usize = 2 * EXTRA_EVENTS;

/// The table of Cluster clients, allocated on first use.
pub(crate) fn table() -> &'static Table<Entry> {
    static CLUSTERS: OnceLock<Table<Entry>> = OnceLock::new();
    CLUSTERS.get_or_init(|| Table::new(HandleKind::ClusterClient, MAX_CLUSTER_CLIENTS))
}

#[cfg(test)]
thread_local! {
    /// Makes the poll panic while it hands an event over, with the handle
    /// held (tests of the poison).
    pub(crate) static PANIC_IN_POLL: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// The queue entries the polls of this thread visited (tests of the
    /// poll's bounded work).
    pub(crate) static POLL_VISITS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Opens a Cluster client with no session.
///
/// # Errors
///
/// [`Status::ResourcesUnavailable`] when its events cannot be reserved,
/// and [`Status::HandlesExhausted`].
pub(crate) fn open(options: Options) -> Result<Handle, Failure> {
    let accepted = Accepted {
        primary: ClusterId(options.primary),
        standby: options.standby.map(ClusterId),
    };
    let mut events = Queue::new();
    events
        .reserve(UNREGISTERED_EVENTS)
        .map_err(|_| Failure::of(Status::ResourcesUnavailable))?;
    Ok(table().insert(Entry {
        client: ClusterClient::new(options.client_id, options.leader, accepted),
        id: options.client_id,
        epoch: None,
        events,
    })?)
}

/// Closes `cluster`.
///
/// # Errors
///
/// The handle's failures.
pub(crate) fn close(cluster: Handle) -> Result<(), Status> {
    let _ = table().remove(cluster)?;
    Ok(())
}

impl Entry {
    /// The most events one feed reports: one per outstanding request, at
    /// most the window, and [`EXTRA_EVENTS`].
    fn worst_case(&self) -> usize {
        let window = self.client.bounds().map_or(0, |bounds| {
            usize::try_from(bounds.window).unwrap_or(usize::MAX)
        });
        window.saturating_add(EXTRA_EVENTS)
    }

    /// Refused, changing nothing, while the queue lacks room for `worst`
    /// more events without growing.
    fn room(&self, worst: usize) -> Result<(), Status> {
        match self.events.room() {
            None => return Err(Status::Internal),
            Some(room) if room < worst => return Err(Status::TooManyPending),
            Some(_) => {}
        }
        Ok(())
    }

    /// Runs `feed` on the client, queueing what it reports, then the
    /// generation and leader changes it made, then removes the queued
    /// resends it made stale: for a feed of one request (`scope`), only
    /// that request's, found through its slot's tag in `O(log K)`; for one
    /// that touches every request (an expiry, a registration, a leader
    /// announcement), every queued one, at most one per outstanding
    /// request and each also reported by the feed itself.
    fn feed(&mut self, scope: Scope, feed: impl FnOnce(&mut ClusterClient, &mut dyn FnMut(Event))) {
        let before = match scope {
            Scope::One(sequence) => self.tag(sequence),
            Scope::All => None,
        };
        let (generation, leader) = (self.client.generation(), self.client.leader());
        let bounds = self.client.bounds().map(Bounds::of);
        let (id, epoch) = (self.id, self.epoch);
        let mut expired = false;
        let mut resent = None;
        {
            let events = &mut self.events;
            let mut sink = |event: Event| {
                if matches!(event, Event::Expired { .. }) {
                    expired = true;
                }
                let at = events.push(record(id, epoch, bounds, event));
                if let Event::Resend(send) = event {
                    resent = Some((send.key.sequence, at));
                }
            };
            feed(&mut self.client, &mut sink);
        }
        if expired {
            self.epoch = None;
        }
        let now = self.client.generation();
        if now > generation {
            let mut changed = Record::of(Kind::GenerationChanged, Status::Ok, id);
            changed.generation = now;
            changed.value = generation;
            let _ = self.events.push(changed);
        }
        let leader_now = self.client.leader();
        if leader_now != leader {
            let status = if leader_now.is_some() {
                Status::Ok
            } else {
                Status::NoLeader
            };
            let mut changed = Record::of(Kind::LeaderChanged, status, id);
            changed.to = leader_now;
            changed.generation = now;
            let _ = self.events.push(changed);
        }
        match scope {
            _ if expired => self.settle_all(),
            Scope::All => self.settle_all(),
            Scope::One(sequence) => self.settle(sequence, before),
        }
        if let Some((sequence, at)) = resent {
            // The new resend overtakes the one the request's tag named
            // before the feed, whatever its attempt: never two queued for
            // one request. (A node `settle` already freed is not live,
            // and no push after it can have reused it.)
            if let Some(old) = before.filter(|old| *old != at) {
                let _ = self.events.unlink(old);
            }
            self.set_tag(sequence, Some(at));
        }
    }

    /// [`Status::Internal`] once the queue's accounting failed (a broken
    /// invariant), checked by every call before and after its work, so
    /// the call that hits it reports it.
    const fn intact(&self) -> Result<(), Status> {
        if self.events.is_broken() {
            return Err(Status::Internal);
        }
        Ok(())
    }

    /// The node of request `sequence`'s queued resend, from its tag.
    fn tag(&self, sequence: u64) -> Option<usize> {
        queue::step();
        self.client
            .tag(sequence)
            .and_then(|tag| usize::try_from(tag).ok())
    }

    /// Sets or clears request `sequence`'s tag, if it is outstanding.
    fn set_tag(&mut self, sequence: u64, at: Option<usize>) {
        queue::step();
        let tag = at.and_then(|at| u64::try_from(at).ok());
        let _ = self.client.set_tag(sequence, tag);
    }

    /// Removes request `sequence`'s resend queued at node `at` if it is
    /// no longer the live attempt.
    fn settle(&mut self, sequence: u64, at: Option<usize>) {
        let Some(at) = at else {
            return;
        };
        let stale = self.events.get(at).is_some_and(|queued| {
            queued
                .resend
                .is_some_and(|send| send.key.sequence == sequence && !self.client.sends_now(&send))
        });
        if stale {
            let _ = self.events.unlink(at);
            self.set_tag(sequence, None);
        }
    }

    /// Removes every queued resend that is no longer the live attempt.
    fn settle_all(&mut self) {
        let mut next = self.events.first_resend();
        while let Some(at) = next {
            next = self.events.next_resend(at);
            let stale = self
                .events
                .get(at)
                .and_then(|queued| queued.resend)
                .filter(|send| !self.client.sends_now(send))
                .map(|send| send.key.sequence);
            if let Some(sequence) = stale {
                let _ = self.events.unlink(at);
                self.set_tag(sequence, None);
            }
        }
    }
}

/// The requests a feed may change.
#[derive(Debug, Clone, Copy)]
enum Scope {
    /// Only this one (an answer, a timeout).
    One(u64),
    /// Every one (a registration, a leader announcement).
    All,
}

impl Entry {
    /// The queued resend `queued` at node `at` as it is handed over:
    /// routed to the leader and cluster followed now, or waiting for a
    /// leader, reported (Codex review of #1309); `None` for an instruction
    /// that is no longer the live attempt, which is discarded and reported
    /// as nothing, since it is no outcome of the request. The call that
    /// makes a resend stale removes it, so none should reach the poll.
    fn delivered(&mut self, at: usize, queued: &Record, send: &Send) -> Option<Record> {
        let sequence = send.key.sequence;
        if self.tag(sequence) == Some(at) {
            self.set_tag(sequence, None);
        }
        let bounds = self.client.bounds().map(Bounds::of);
        match self.client.resend_now(send) {
            Delivery::Send(now) => Some(record(self.id, None, bounds, Event::Resend(now))),
            Delivery::NoLeader { sequence } => Some(record(
                self.id,
                Some(queued.epoch),
                bounds,
                Event::NoLeader { sequence },
            )),
            Delivery::Stale => None,
        }
    }
}

/// Queues `record` on `cluster` as is, past every check (tests of the
/// poll's fail-safe path).
#[cfg(test)]
pub(crate) fn inject(cluster: Handle, record: Record) -> Result<(), Status> {
    table().with(cluster, |entry| {
        let _ = entry.events.push(record);
    })
}

/// Breaks `cluster`'s queue accounting (tests of the fail-safe path).
#[cfg(test)]
pub(crate) fn break_accounting(cluster: Handle) -> Result<(), Status> {
    table().with(cluster, |entry| entry.events.break_accounting())
}

/// The records queued on `cluster`, oldest first (tests).
#[cfg(test)]
pub(crate) fn queued(cluster: Handle) -> Result<Vec<Record>, Status> {
    table().with(cluster, |entry| entry.events.records())
}

/// `event` as a record, under the session `epoch` with `bounds`.
fn record(id: u64, epoch: Option<u64>, bounds: Option<Bounds>, event: Event) -> Record {
    let epoch = epoch.unwrap_or(0);
    let window = bounds.map_or(0, |bounds| u64::from(bounds.window));
    let mut out = Record::of(Kind::Completed, Status::Ok, id);
    out.epoch = epoch;
    match event {
        Event::Completed { sequence, answer } => {
            out.sequence = sequence;
            let (reply, status, value) = match answer {
                Answer::Applied => (ReplyKind::Applied, Status::Ok, 0),
                Answer::Retained => (ReplyKind::Retained, Status::Ok, 0),
                Answer::Duplicate => (ReplyKind::Duplicate, Status::Duplicate, 0),
                Answer::ReplyTooLarge => (
                    ReplyKind::ReplyTooLarge,
                    Status::ReplyTooLarge,
                    bounds.map_or(0, |bounds| u64::from(bounds.response_bytes)),
                ),
                Answer::PayloadMismatch => (ReplyKind::PayloadMismatch, Status::PayloadMismatch, 0),
                // The client reports these as events of their own; an
                // answer a later client adds is no outcome this ABI names:
                // unknown, never a reply it did not get.
                _ => {
                    out.kind = Kind::Unknown;
                    out.status = Status::OutcomeUnknown;
                    return out;
                }
            };
            out.reply = Some(reply);
            out.status = status;
            out.value = value;
        }
        Event::Resend(send) => {
            let sent = Sent::from(send);
            out.kind = Kind::Resend;
            out.epoch = sent.epoch;
            out.sequence = sent.sequence;
            out.to = Some(sent.to);
            out.attempt = sent.attempt;
            out.lowest_unanswered = sent.lowest_unanswered;
            out.cluster = sent.cluster;
            out.resend = Some(send);
        }
        Event::Unknown { client, sequence } => {
            out.kind = Kind::Unknown;
            out.status = Status::OutcomeUnknown;
            out.client = client;
            out.sequence = sequence;
        }
        Event::Expired { client, epoch } => {
            out.kind = Kind::Expired;
            out.status = Status::SessionExpired;
            out.client = client;
            out.epoch = epoch;
            out.value = bounds.map_or(0, |bounds| bounds.ttl_ns);
        }
        Event::StaleGeneration {
            generation,
            highest,
        } => {
            out.kind = Kind::StaleGeneration;
            out.status = Status::StaleGeneration;
            out.generation = generation;
            out.value = highest;
        }
        Event::ForeignCluster { received } => {
            out.kind = Kind::ForeignCluster;
            out.status = Status::ForeignCluster;
            out.cluster = received.0;
        }
        Event::Busy { sequence } => {
            out.kind = Kind::Busy;
            out.status = Status::WindowFull;
            out.sequence = sequence;
            out.value = window;
        }
        Event::OutOfOrder { sequence, expected } => {
            out.kind = Kind::OutOfOrder;
            out.status = Status::OutOfOrder;
            out.sequence = sequence;
            out.value = expected;
        }
        // No code of its own in this ABI yet (karyos#1722): the request
        // stays open, which is what an unknown outcome says.
        Event::Refused { sequence, .. } => {
            out.kind = Kind::Unknown;
            out.status = Status::OutcomeUnknown;
            out.sequence = sequence;
        }
        Event::NoLeader { sequence } => {
            out.kind = Kind::NoLeader;
            out.status = Status::NoLeader;
            out.sequence = sequence;
        }
    }
    out
}

/// The status of a refused submit or retry, with its detail.
fn submit_failure(error: SubmitError) -> Failure {
    match error {
        SubmitError::NotRegistered => Status::NotRegistered.into(),
        SubmitError::WindowFull { window } => {
            Failure::with(Status::WindowFull, 0, u64::from(window))
        }
        SubmitError::NoLeader => Status::NoLeader.into(),
        SubmitError::NotOutstanding { sequence } => {
            Failure::with(Status::NotOutstanding, 0, sequence)
        }
        SubmitError::Exhausted => Status::SequencesExhausted.into(),
        _ => Status::Unknown.into(),
    }
}

/// Feeds `cluster` the session `epoch` with `bounds` that the server
/// stamped `from` opened for it.
///
/// # Errors
///
/// [`Status::InvalidArgument`] for a zero bound or a window above
/// [`MAX_WINDOW`]; [`Status::TooManyPending`] while the events lack room;
/// [`Status::ResourcesUnavailable`] when the window cannot be reserved;
/// [`Status::ForeignCluster`], [`Status::StaleGeneration`] and
/// [`Status::StaleSession`] for a registration refused (the first two
/// also reported as events); the handle's failures.
pub(crate) fn registered(
    cluster: Handle,
    epoch: u64,
    bounds: Bounds,
    from: ([u8; 32], u64),
) -> Result<(), Status> {
    if bounds.sessions == 0
        || bounds.window == 0
        || bounds.window > MAX_WINDOW
        || bounds.response_bytes == 0
        || bounds.ttl_ns == 0
    {
        return Err(Status::InvalidArgument);
    }
    table().with(cluster, |entry| {
        let worst = entry.worst_case();
        entry.room(worst)?;
        // The room the new window needs, reserved before the session
        // opens: twice the worst feed, so a feed is refused only once that
        // many events wait unpolled.
        let window = usize::try_from(bounds.window).map_err(|_| Status::InvalidArgument)?;
        let wanted = window
            .saturating_add(EXTRA_EVENTS)
            .saturating_mul(2)
            .max(worst.saturating_mul(2));
        entry
            .events
            .reserve(wanted)
            .map_err(|_| Status::ResourcesUnavailable)?;
        let stamp = Stamp {
            cluster: ClusterId(from.0),
            generation: from.1,
        };
        let registration = Registered::new(epoch, bounds.config());
        let mut refused = None;
        entry.feed(Scope::All, |client, sink| {
            refused = client.registered(registration, stamp, sink).err();
        });
        entry.intact()?;
        match refused {
            None => {
                entry.epoch = entry.client.bounds().is_some().then_some(epoch);
                Ok(())
            }
            Some(RegisterError::ForeignCluster { .. }) => Err(Status::ForeignCluster),
            Some(RegisterError::StaleGeneration { .. }) => Err(Status::StaleGeneration),
            Some(RegisterError::Stale { .. }) => Err(Status::StaleSession),
            // Every incarnation used: nothing changed; a new client is
            // needed.
            Some(RegisterError::Exhausted) => Err(Status::ResourcesUnavailable),
            Some(_) => Err(Status::Unknown),
        }
    })?
}

/// The next request of `cluster`, to send to its leader.
///
/// # Errors
///
/// The typed refusals of [`submit_failure`] and the handle's failures.
pub(crate) fn submit(cluster: Handle) -> Result<Sent, Failure> {
    table()
        .with(cluster, |entry| {
            entry.intact()?;
            entry
                .client
                .submit()
                .map(Sent::from)
                .map_err(submit_failure)
        })
        .map_err(Failure::from)?
}

/// The caller's retry of `sequence`: the same request, a new attempt, to
/// the current leader.
///
/// # Errors
///
/// As [`submit`].
pub(crate) fn retry(cluster: Handle, sequence: u64) -> Result<Sent, Failure> {
    table()
        .with(cluster, |entry| {
            entry.intact()?;
            let before = entry.tag(sequence);
            let sent = entry
                .client
                .retry(sequence)
                .map(Sent::from)
                .map_err(submit_failure);
            // The retry's new attempt overtakes a resend of the request
            // still queued.
            entry.settle(sequence, before);
            entry.intact()?;
            sent
        })
        .map_err(Failure::from)?
}

/// Feeds `cluster` the answer `reply` (with `value`) to the send named
/// `key`, from the server stamped `from`.
///
/// # Errors
///
/// [`Status::TooManyPending`] while the events lack room, and the handle's
/// failures.
pub(crate) fn replied(
    cluster: Handle,
    key: (u64, u64, u32),
    from: ([u8; 32], u64),
    reply: ReplyKind,
    value: u64,
) -> Result<(), Status> {
    let reply = match reply {
        // An answer of unknown outcome makes the request unknown and never
        // sends it again (item 44), checked and stamped as every answer is.
        ReplyKind::Unknown => Reply::Unknown,
        ReplyKind::Applied => Reply::Outcome(Answer::Applied),
        ReplyKind::Retained => Reply::Outcome(Answer::Retained),
        ReplyKind::Duplicate => Reply::Outcome(Answer::Duplicate),
        ReplyKind::ReplyTooLarge => Reply::Outcome(Answer::ReplyTooLarge),
        ReplyKind::SessionExpired => Reply::Outcome(Answer::SessionExpired),
        ReplyKind::WindowFull => Reply::Outcome(Answer::WindowFull),
        ReplyKind::PayloadMismatch => Reply::Outcome(Answer::PayloadMismatch),
        ReplyKind::OutOfOrder => Reply::Outcome(Answer::OutOfOrder { expected: value }),
        ReplyKind::Redirect => Reply::Redirect {
            leader: Some(value),
        },
        ReplyKind::RedirectNoLeader => Reply::Redirect { leader: None },
    };
    let key = Key {
        epoch: key.0,
        sequence: key.1,
        attempt: key.2,
    };
    let stamp = Stamp {
        cluster: ClusterId(from.0),
        generation: from.1,
    };
    table().with(cluster, |entry| {
        entry.room(entry.worst_case())?;
        entry.feed(Scope::One(key.sequence), |client, sink| {
            client.replied(key, stamp, reply, sink);
        });
        entry.intact()
    })?
}

/// Feeds `cluster` a leader change to `leader` announced by the server
/// stamped `from`: every outstanding request becomes unknown.
///
/// # Errors
///
/// As [`replied`].
pub(crate) fn leader_changed(
    cluster: Handle,
    leader: Option<u64>,
    from: ([u8; 32], u64),
) -> Result<(), Status> {
    let stamp = Stamp {
        cluster: ClusterId(from.0),
        generation: from.1,
    };
    table().with(cluster, |entry| {
        entry.room(entry.worst_case())?;
        entry.feed(Scope::All, |client, sink| {
            client.leader_changed(leader, stamp, sink);
        });
        entry.intact()
    })?
}

/// Feeds `cluster` the timeout of the send named `key`: its request's
/// outcome is unknown, and it is not sent again.
///
/// # Errors
///
/// As [`replied`].
pub(crate) fn timed_out(cluster: Handle, key: (u64, u64, u32)) -> Result<(), Status> {
    let key = Key {
        epoch: key.0,
        sequence: key.1,
        attempt: key.2,
    };
    table().with(cluster, |entry| {
        entry.room(entry.worst_case())?;
        entry.feed(Scope::One(key.sequence), |client, sink| {
            client.timed_out(key, sink);
        });
        entry.intact()
    })?
}

/// Hands at most `limit` queued events of `cluster` to `handler`, oldest
/// first, each taken off the queue before its call, and returns how many.
///
/// # Errors
///
/// The handle's failures, with nothing delivered; [`Status::Internal`]
/// once the queue's accounting failed (a broken invariant).
pub(crate) fn poll(
    cluster: Handle,
    limit: u32,
    handler: &mut dyn FnMut(&Record),
) -> Result<u32, Status> {
    table().with(cluster, |entry| {
        entry.intact()?;
        let mut delivered = 0u32;
        // A stale resend never waits in the queue: the call that makes one
        // stale unlinks it in `O(1)` through its request's tag, and a new
        // resend unlinks the one it overtakes. One found here anyway is
        // discarded unreported and the poll goes on, so it never blocks
        // the events behind it and a poll that delivers nothing found
        // nothing deliverable; each discard frees its entry, so the poll
        // still ends within the queue's reserved length.
        while delivered < limit {
            let Some((at, event)) = entry.events.pop_front() else {
                break;
            };
            entry.intact()?;
            #[cfg(test)]
            POLL_VISITS.with(|visits| visits.set(visits.get().saturating_add(1)));
            let event = match event.resend {
                Some(send) => match entry.delivered(at, &event, &send) {
                    Some(event) => event,
                    None => continue,
                },
                None => event,
            };
            #[cfg(test)]
            if PANIC_IN_POLL.with(core::cell::Cell::get) {
                std::panic::resume_unwind(Box::new("a panic in the cluster poll"));
            }
            handler(&event);
            delivered = delivered.saturating_add(1);
        }
        entry.intact()?;
        Ok(delivered)
    })?
}

/// The highest generation `cluster` has seen.
///
/// # Errors
///
/// [`Status::Internal`] once the queue's accounting failed, and the
/// handle's failures.
pub(crate) fn generation(cluster: Handle) -> Result<u64, Status> {
    table()
        .with(cluster, |entry| {
            entry.intact()?;
            Ok(entry.client.generation())
        })
        .and_then(core::convert::identity)
}

/// The leader `cluster` sends to, if known.
///
/// # Errors
///
/// [`Status::Internal`] once the queue's accounting failed, and the
/// handle's failures.
pub(crate) fn leader(cluster: Handle) -> Result<Option<u64>, Status> {
    table()
        .with(cluster, |entry| {
            entry.intact()?;
            Ok(entry.client.leader())
        })
        .and_then(core::convert::identity)
}

/// The bounds the cluster advertised to `cluster`'s session.
///
/// # Errors
///
/// [`Status::NotRegistered`] without a session, [`Status::Internal`] once
/// the queue's accounting failed, and the handle's failures.
pub(crate) fn bounds(cluster: Handle) -> Result<Bounds, Status> {
    table()
        .with(cluster, |entry| {
            entry.intact()?;
            Ok(entry.client.bounds().map(Bounds::of))
        })??
        .ok_or(Status::NotRegistered)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: [u8; 32] = [0x11; 32];

    fn bounds_of(window: u32) -> Bounds {
        Bounds {
            sessions: 4,
            window,
            response_bytes: 64,
            ttl_ns: 1_000,
        }
    }

    /// An outcome this ABI has no code for is an unknown one, with no
    /// reply: never an applied reply (karyos#1722).
    #[test]
    fn an_outcome_without_a_code_is_reported_unknown() {
        let refusal = karyos_cluster::service::CoreRefusal::PastStop;
        for event in [
            Event::Refused {
                sequence: 3,
                refusal,
            },
            Event::Completed {
                sequence: 3,
                answer: Answer::Refused(refusal),
            },
        ] {
            let record = record(9, Some(7), None, event);
            assert_eq!(record.kind, Kind::Unknown);
            assert_eq!(record.status, Status::OutcomeUnknown);
            assert_eq!(record.reply, None);
            assert_eq!((record.client, record.epoch, record.sequence), (9, 7, 3));
        }
    }

    #[test]
    fn a_zero_or_oversized_bound_is_refused_before_the_handle() {
        let null = Handle::from_raw(0);
        for bounds in [
            bounds_of(0),
            bounds_of(MAX_WINDOW + 1),
            Bounds {
                ttl_ns: 0,
                ..bounds_of(1)
            },
            Bounds {
                sessions: 0,
                ..bounds_of(1)
            },
            Bounds {
                response_bytes: 0,
                ..bounds_of(1)
            },
        ] {
            assert_eq!(
                registered(null, 1, bounds, (LIVE, 1)),
                Err(Status::InvalidArgument)
            );
        }
        assert_eq!(
            registered(null, 1, bounds_of(1), (LIVE, 1)),
            Err(Status::InvalidHandle)
        );
    }

    /// Each refusal of a submit or a retry has its own status and detail;
    /// the exhausted sequences, which a test cannot reach in time, too.
    #[test]
    fn every_submit_refusal_has_its_status() {
        assert_eq!(
            submit_failure(SubmitError::NotRegistered),
            Failure::of(Status::NotRegistered)
        );
        assert_eq!(
            submit_failure(SubmitError::WindowFull { window: 3 }),
            Failure::with(Status::WindowFull, 0, 3)
        );
        assert_eq!(
            submit_failure(SubmitError::NoLeader),
            Failure::of(Status::NoLeader)
        );
        assert_eq!(
            submit_failure(SubmitError::NotOutstanding { sequence: 5 }),
            Failure::with(Status::NotOutstanding, 0, 5)
        );
        assert_eq!(
            submit_failure(SubmitError::Exhausted),
            Failure::of(Status::SequencesExhausted)
        );
    }
}
