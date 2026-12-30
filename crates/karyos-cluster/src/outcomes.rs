// SPDX-License-Identifier: Apache-2.0

//! Who waits for an outcome, and what becomes of one without room (ADR-0152
//! section 5, karyos#1717).
//!
//! A server that took a request or a registration owes one outcome for it. It
//! goes to one of two [`Destination`]s: to a client of its own, or through
//! the server that forwarded it. A host gives each a bounded room, and an
//! outcome without room waits in the node:
//!
//! - **One of an entry that applies** waits in the log. The node asks for the
//!   room of the largest answer that the entry can have before anything of it
//!   changes, and without it applies nothing more in that call.
//! - **An unknown one**, of a lost leadership, of a container that stopped or
//!   of a node that went down, has no entry that will answer it. It waits in
//!   [`Kept`], apart from those that still wait for an entry.
//!
//! **Who goes first.** Of what waits for one destination, the unknown
//! outcomes go before the entry: they are short and there is a last one.
//! The two destinations do not wait for each other, but for the entries, which
//! apply in their order. Among this server's own clients an answer that came
//! from another server takes turns with what waits here: one goes first after
//! the room was cleared, and no second one before an outcome of this server
//! has gone.

use std::collections::VecDeque;
use std::num::{NonZeroU16, NonZeroU32};

use karyos_codec::{ENVELOPE_LENGTH, Template, VAR_HEADER_LENGTH};

use crate::backlog::Pressure;
use crate::dedup::{Outcome, RegisterError};
use crate::driver::NodeId;
use crate::node::{Answer, Delivery, Outbox};
use crate::peer_codec::{
    AnswerCode, FORWARD_REGISTER, FORWARD_REQUEST, MAX_TAIL, NotProposed, PeerMessage,
    RELAY_ANSWER, RELAY_NOT_PROPOSED, RELAY_REGISTER_REFUSED, RELAY_REGISTERED, RegisterRefusal,
    RelayAnswer, RelayNotProposed, RelayRegisterRefused, RelayRegistered, ServerId, Token,
};
use crate::peer_frame::PEER_HEADER_LEN;
use crate::service::{ActiveVersion, CoreRefusal, Envelope};
use crate::{DedupConfig, Request};

/// Why a server did not take a client's request or registration. Nothing was
/// proposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotTaken {
    /// The node is down.
    #[error("the node is down")]
    Down,
    /// It does not lead, or its container stopped.
    #[error("the server does not lead")]
    NotLeader {
        /// The leader that it knows of.
        leader: Option<NodeId>,
    },
    /// It has no room now, and the client may try again.
    #[error("no room now: {0:?}")]
    Backpressure(Pressure),
    /// The log has no session bounds yet, and the client may try again.
    #[error("the log has no session bounds yet")]
    BoundsPending,
    /// The active version does not run the command.
    #[error("the command needs version {required:?}, the active one is {active:?}")]
    VersionInactive {
        /// The version that it needs, if the active one knows the command.
        required: Option<u32>,
        /// The active version.
        active: ActiveVersion,
    },
    /// The cluster is stopping for a coordinated restart.
    #[error("the cluster is stopping")]
    Stopping,
    /// No server takes it: a client or an epoch of 0, or a command that is
    /// too long.
    #[error("no server takes this message")]
    Malformed,
}

impl NotTaken {
    /// What the answer to a client says. `None` where a server says nothing.
    fn reason(self) -> Option<NotProposed> {
        Some(match self {
            Self::Down | Self::Malformed => return None,
            Self::NotLeader { leader } => NotProposed::NotLeader {
                leader: leader.and_then(ServerId::new),
            },
            Self::Backpressure(_) => NotProposed::Backpressure,
            Self::BoundsPending => NotProposed::BoundsPending,
            Self::VersionInactive { required, active } => {
                let (active_service, active_schema) = versions(active)?;
                NotProposed::VersionInactive {
                    required_service: required.unwrap_or(0),
                    active_service,
                    active_schema,
                }
            }
            Self::Stopping => NotProposed::Stopping,
        })
    }

    /// Whether a client that asked with a message gets an answer.
    pub(crate) const fn is_said(self) -> bool {
        !matches!(self, Self::Down | Self::Malformed)
    }
}

/// The active versions as schema 7 has them: neither is ever 0.
fn versions(active: ActiveVersion) -> Option<(NonZeroU32, NonZeroU16)> {
    Some((
        NonZeroU32::new(active.service)?,
        NonZeroU16::new(active.schema)?,
    ))
}

/// What a server tells a client. A reply is still the session table's.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Told<'a> {
    /// Its session opened, under the bounds of the table.
    Registered { epoch: u64, bounds: DedupConfig },
    /// No session opened, or nobody knows.
    NotRegistered(RegisterRefusal),
    /// What became of its request.
    Became {
        request: Request,
        outcome: Became<'a>,
    },
    /// Server `own` proposed nothing for it.
    NotProposed { why: NotTaken, own: NodeId },
}

/// What became of a request that was proposed.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Became<'a> {
    /// The session table's outcome.
    Applied(Outcome<'a>),
    /// The container refused its entry.
    Refused(CoreRefusal),
    /// Nobody knows.
    Unknown,
}

impl Became<'_> {
    fn code(&self) -> AnswerCode {
        match self {
            Self::Applied(outcome) => match *outcome {
                Outcome::Applied(_) => AnswerCode::Applied,
                Outcome::Retained(_) => AnswerCode::AppliedBefore,
                Outcome::Duplicate => AnswerCode::ReplyGone,
                Outcome::ReplyTooLarge => AnswerCode::ReplyTooLarge,
                Outcome::SessionExpired => AnswerCode::SessionExpired,
                Outcome::WindowFull => AnswerCode::WindowFull,
                Outcome::PayloadMismatch => AnswerCode::OtherCommand,
                Outcome::OutOfOrder { expected } => AnswerCode::OutOfOrder { expected },
            },
            Self::Refused(refusal) => match *refusal {
                CoreRefusal::VersionInactive { active } => versions(active).map_or(
                    AnswerCode::Unknown,
                    |(active_service, active_schema)| AnswerCode::VersionInactive {
                        active_service,
                        active_schema,
                    },
                ),
                CoreRefusal::PastStop => AnswerCode::PastStop,
                // Refusals of an operator's entry, never of a client's.
                CoreRefusal::Falls
                | CoreRefusal::NoChange
                | CoreRefusal::Pending
                | CoreRefusal::Overflow => AnswerCode::Unknown,
            },
            Self::Unknown => AnswerCode::Unknown,
        }
    }

    const fn reply(&self) -> &[u8] {
        match self {
            Self::Applied(Outcome::Applied(reply) | Outcome::Retained(reply)) => reply,
            _ => &[],
        }
    }
}

impl From<RegisterError> for RegisterRefusal {
    fn from(error: RegisterError) -> Self {
        match error {
            RegisterError::SessionsExhausted => Self::SessionsFull,
            RegisterError::NotAfter { .. } => Self::OutOfOrder,
        }
    }
}

/// The generation of a server that no promotion has raised. A node has none
/// yet.
const GENERATION: u64 = 0;

impl Told<'_> {
    /// Its length in schema 7.
    pub(crate) const fn length(&self) -> usize {
        match self {
            Self::Registered { .. } => fixed(&RELAY_REGISTERED),
            Self::NotRegistered(_) => fixed(&RELAY_REGISTER_REFUSED),
            Self::Became { outcome, .. } => answer_length(outcome.reply().len()),
            Self::NotProposed { .. } => fixed(&RELAY_NOT_PROPOSED),
        }
    }

    /// The message of schema 7 for `taker`. `None` for what a server never
    /// says.
    pub(crate) fn message(&self, taker: Taker) -> Option<PeerMessage<'_>> {
        let Taker { client, token, .. } = taker;
        let generation = GENERATION;
        Some(match self {
            Self::Registered { epoch, bounds } => PeerMessage::RelayRegistered(RelayRegistered {
                client,
                token,
                generation,
                epoch: *epoch,
                ttl: bounds.ttl,
                sessions: bounds.sessions,
                window: bounds.window,
                response_bytes: bounds.response_bytes,
            }),
            Self::NotRegistered(reason) => {
                PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
                    client,
                    token,
                    generation,
                    reason: *reason,
                })
            }
            Self::Became { request, outcome } => PeerMessage::RelayAnswer(RelayAnswer {
                client,
                token,
                generation,
                epoch: request.epoch,
                sequence: request.sequence,
                code: outcome.code(),
                reply: outcome.reply(),
            }),
            Self::NotProposed { why, .. } => PeerMessage::RelayNotProposed(RelayNotProposed {
                client,
                token,
                generation,
                reason: why.reason()?,
            }),
        })
    }

    /// The value that a harness's client gets, a reply in one of `buffers`
    /// when there is one.
    fn value<M>(&self, buffers: &mut Vec<Vec<u8>>) -> Delivery<M> {
        match *self {
            Self::Registered { epoch, .. } => Delivery::Registered { epoch },
            Self::NotRegistered(RegisterRefusal::Unknown) => Delivery::RegisterUnknown,
            Self::NotRegistered(_) => Delivery::RegisterRefused,
            Self::Became { request, outcome } => Delivery::Answer {
                request,
                answer: Answer::of(outcome, buffers),
            },
            Self::NotProposed { why, own } => match why {
                NotTaken::NotLeader { leader } => Delivery::NotLeader { leader },
                NotTaken::Backpressure(pressure) => Delivery::Backpressure(pressure),
                // It leads: the client tries again there.
                NotTaken::BoundsPending => Delivery::NotLeader { leader: Some(own) },
                _ => Delivery::NotLeader { leader: None },
            },
        }
    }
}

/// How an answer reaches its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// The client is this server's own.
    Direct,
    /// The server that forwarded its message has it.
    Through(NodeId),
}

/// Who a server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Taker {
    pub route: Route,
    pub client: u64,
    /// The client's own, returned as it came. It is never in the log.
    pub token: Token,
}

impl Taker {
    /// A client of a harness, which has no token.
    pub(crate) const fn harness(route: Route, client: NodeId) -> Self {
        Self {
            route,
            client: client as u64,
            token: Token([0; 16]),
        }
    }

    pub(crate) const fn destination(&self) -> Destination {
        match self.route {
            Route::Direct => Destination::Clients,
            Route::Through(_) => Destination::Servers,
        }
    }
}

/// Where answers have their room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    /// This server's own clients.
    Clients,
    /// The other servers, for theirs.
    Servers,
}

/// The bytes before each message in its room.
pub(crate) const RECORD: usize = 8;

impl Destination {
    /// The room that a message of schema 7 with `length` bytes takes. A sum
    /// that saturates has no room anywhere: no part has `usize::MAX` bytes.
    pub(crate) const fn room(self, length: usize) -> usize {
        let header = match self {
            Self::Clients => 0,
            Self::Servers => PEER_HEADER_LEN,
        };
        length.saturating_add(RECORD).saturating_add(header)
    }
}

/// A message of `template` without its variable part.
const fn fixed(template: &Template) -> usize {
    ENVELOPE_LENGTH + template.block_length as usize
}

/// The length in schema 7 of the largest answer to a request whose reply has
/// at most `reply` bytes.
pub(crate) const fn answer_length(reply: usize) -> usize {
    fixed(&RELAY_ANSWER).saturating_add(reply)
}

/// The longest reply that a server can pass on in a frame of at most
/// `largest_frame` bytes.
pub(crate) const fn longest_reply(largest_frame: usize) -> usize {
    let room = largest_frame.saturating_sub(PEER_HEADER_LEN + answer_length(0));
    if room < MAX_TAIL { room } else { MAX_TAIL }
}

/// The length in schema 7 of `envelope`, a client's, when it is forwarded.
pub(crate) const fn length_of(envelope: &Envelope<'_>) -> usize {
    match envelope {
        Envelope::Request { command, .. } => {
            (fixed(&FORWARD_REQUEST) + VAR_HEADER_LENGTH).saturating_add(command.len())
        }
        _ => fixed(&FORWARD_REGISTER),
    }
}

/// What a server answers when its entry applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Pending {
    /// A registration of this client.
    Register(u64),
    /// A request: client, epoch and sequence.
    Request(u64, u64, u64),
}

impl Pending {
    /// The key that `envelope` answers when it applies.
    pub(crate) const fn of(envelope: &Envelope<'_>) -> Option<Self> {
        match *envelope {
            Envelope::Register { client } => Some(Self::Register(client)),
            Envelope::Request { request, .. } => Some(Self::Request(
                request.client,
                request.epoch,
                request.sequence,
            )),
            _ => None,
        }
    }

    /// The length of its largest answer, when a reply has at most `reply`
    /// bytes.
    const fn largest_answer(self, reply: usize) -> usize {
        match self {
            Self::Register(_) => fixed(&RELAY_REGISTERED),
            Self::Request(..) => answer_length(reply),
        }
    }

    /// That what becomes of it is unknown.
    fn unknown(self) -> Told<'static> {
        match self {
            Self::Register(_) => Told::NotRegistered(RegisterRefusal::Unknown),
            Self::Request(client, epoch, sequence) => Told::Became {
                request: Request::new(client, epoch, sequence, sequence),
                outcome: Became::Unknown,
            },
        }
    }
}

const _: () = assert!(fixed(&RELAY_REGISTERED) > fixed(&RELAY_REGISTER_REFUSED));

/// A registration or request this server proposed and has not answered.
///
/// It waits for one log entry, by its index
/// ([`ConsensusCore::received`] after the proposal). An entry of another
/// term there replaced the one it waits for, and an entry of its term with
/// another key means a broken core: either way its outcome is unknown.
///
/// [`ConsensusCore::received`]: crate::driver::ConsensusCore::received
#[derive(Debug, Clone, Copy)]
pub(crate) struct Waiter {
    pub index: u64,
    /// The term it was proposed in.
    pub term: u64,
    pub key: Pending,
    pub taker: Taker,
}

impl Waiter {
    /// The length of the largest answer of its entry.
    pub(crate) const fn largest_answer(&self, reply: usize) -> usize {
        self.key.largest_answer(reply)
    }
}

/// Where a node puts what it sends and answers.
pub(crate) trait Sink<M> {
    /// `message` for server `to`, of a node that sends values. `false` when
    /// it does not go: to the core it is a lost one.
    #[must_use]
    fn send(&mut self, to: NodeId, message: Delivery<M>) -> bool;

    /// Whether a message of schema 7 with `length` bytes has room.
    fn fits(&self, destination: Destination, length: usize) -> bool;

    /// `told` for `taker`. One that must not be lost has asked for its room
    /// before. `false`, with nothing added, when it does not go in all the
    /// same: it is still owed. A sink of values takes a reply's buffer from
    /// `buffers`.
    #[must_use]
    fn answer(&mut self, taker: Taker, told: &Told<'_>, buffers: &mut Vec<Vec<u8>>) -> bool;

    /// `envelope` of this server's own client `taker`, for the leader.
    /// `false`, with nothing added, when it does not go in.
    #[must_use]
    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>) -> bool;
}

/// `envelope` as its client sent it.
fn message_of<M>(envelope: &Envelope<'_>) -> Delivery<M> {
    match *envelope {
        Envelope::Request { request, command } => Delivery::Request {
            request,
            command: command.to_vec(),
        },
        // A client sends nothing else.
        _ => Delivery::Register,
    }
}

/// A harness's outbox has room for everything. What is for a client whose
/// number no node has is for nobody, so it is not owed.
impl<M> Sink<M> for Outbox<Delivery<M>> {
    fn send(&mut self, to: NodeId, message: Delivery<M>) -> bool {
        self.push((to, message));
        true
    }

    fn fits(&self, _: Destination, _: usize) -> bool {
        true
    }

    fn answer(&mut self, taker: Taker, told: &Told<'_>, buffers: &mut Vec<Vec<u8>>) -> bool {
        let Ok(client) = NodeId::try_from(taker.client) else {
            return true;
        };
        let message = told.value(buffers);
        self.push(match taker.route {
            Route::Direct => (client, message),
            Route::Through(server) => (
                server,
                Delivery::Relay {
                    client,
                    message: Box::new(message),
                },
            ),
        });
        true
    }

    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>) -> bool {
        if let Ok(client) = NodeId::try_from(taker.client) {
            self.push((
                leader,
                Delivery::Forward {
                    client,
                    message: Box::new(message_of(envelope)),
                },
            ));
        }
        true
    }
}

/// No room at all: what a node owes when it closes stays in its [`Kept`].
pub(crate) struct NoRoom;

impl<M> Sink<M> for NoRoom {
    fn send(&mut self, _: NodeId, _: Delivery<M>) -> bool {
        false
    }

    fn fits(&self, _: Destination, _: usize) -> bool {
        false
    }

    fn answer(&mut self, _: Taker, _: &Told<'_>, _: &mut Vec<Vec<u8>>) -> bool {
        false
    }

    fn forward(&mut self, _: NodeId, _: Taker, _: &Envelope<'_>) -> bool {
        false
    }
}

/// What a node owes and has had no room for (see the module).
#[derive(Debug, Default)]
pub(crate) struct Kept {
    /// The unknown outcomes, in the order in which they became so.
    unknown: VecDeque<Waiter>,
    /// Where the answer of the next entry to apply had no room in the last
    /// call.
    entry: Option<Destination>,
    /// Whether another server's answer went to this server's clients since
    /// an outcome of its own waits for them.
    relayed: bool,
}

impl Kept {
    pub(crate) const fn new(unknown: VecDeque<Waiter>) -> Self {
        Self {
            unknown,
            entry: None,
            relayed: false,
        }
    }

    /// The unknown outcomes.
    pub(crate) fn len(&self) -> usize {
        self.unknown.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Waiter> {
        self.unknown.iter()
    }

    pub(crate) fn clear(&mut self) {
        self.unknown.clear();
        self.entry = None;
        self.relayed = false;
    }

    /// What becomes of `waiter` is unknown.
    pub(crate) fn push(&mut self, waiter: Waiter) {
        self.unknown.push_back(waiter);
    }

    /// Whether something waits for `destination`.
    pub(crate) fn waits(&self, destination: Destination) -> bool {
        self.entry == Some(destination) || self.unknown_for(destination)
    }

    fn unknown_for(&self, destination: Destination) -> bool {
        self.unknown
            .iter()
            .any(|waiter| waiter.taker.destination() == destination)
    }

    /// Hands out the unknown outcomes that have room, for each destination
    /// in their order.
    pub(crate) fn hand_out<M>(&mut self, out: &mut dyn Sink<M>) {
        let mut full = [false; 2];
        let relayed = &mut self.relayed;
        self.unknown.retain(|waiter| {
            let destination = waiter.taker.destination();
            let [clients, servers] = &mut full;
            let full = match destination {
                Destination::Clients => clients,
                Destination::Servers => servers,
            };
            let told = waiter.key.unknown();
            // It has no reply. One that does not go in stays.
            *full = *full
                || !out.fits(destination, told.length())
                || !out.answer(waiter.taker, &told, &mut Vec::new());
            if !*full {
                *relayed &= destination != Destination::Clients;
            }
            *full
        });
    }

    /// No entry waits for room, as far as is known.
    pub(crate) const fn retry(&mut self) {
        self.entry = None;
    }

    /// Whether the entry of `waiter` may apply: its largest answer has room,
    /// and no unknown outcome waits for the same.
    pub(crate) fn admits<M>(&mut self, waiter: &Waiter, reply: usize, out: &dyn Sink<M>) -> bool {
        let destination = waiter.taker.destination();
        let admits =
            !self.unknown_for(destination) && out.fits(destination, waiter.largest_answer(reply));
        if !admits {
            self.entry = Some(destination);
        }
        admits
    }

    /// An entry's answer went to `destination`.
    pub(crate) fn answered(&mut self, destination: Destination) {
        self.relayed &= destination != Destination::Clients;
    }

    /// Whether another server's answer of `length` bytes may go to this
    /// server's clients now.
    pub(crate) fn relays<M>(&self, length: usize, out: &dyn Sink<M>) -> bool {
        !(self.relayed && self.waits(Destination::Clients))
            && out.fits(Destination::Clients, length)
    }

    /// Another server's answer went to this server's clients.
    pub(crate) fn passed(&mut self) {
        self.relayed |= self.waits(Destination::Clients);
    }

    /// Whether a message that may be lost, or refused, has room with the
    /// servers: what waits for it goes first.
    pub(crate) fn spares<M>(&self, length: usize, out: &dyn Sink<M>) -> bool {
        !self.waits(Destination::Servers) && out.fits(Destination::Servers, length)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test helpers, as ADR-0007 allows in tests"
    )]

    use super::*;

    fn taker(route: Route) -> Taker {
        Taker {
            route,
            client: 9,
            token: Token([1; 16]),
        }
    }

    /// The length that a node asks room for is the one of the message, for
    /// each kind, and none is longer than the largest of its entry.
    #[test]
    fn an_answer_has_the_length_that_was_asked_for() {
        let request = Request::new(9, 1, 1, 1);
        let bounds = DedupConfig::default();
        let reply = &[7; 300][..];
        let request_largest = Pending::Request(9, 1, 1).largest_answer(300);
        let register_largest = Pending::Register(9).largest_answer(300);
        let became = |outcome| (Told::Became { request, outcome }, request_largest);
        let refused = |why| (Told::NotProposed { why, own: 1 }, usize::MAX);
        let not = |reason| (Told::NotRegistered(reason), register_largest);
        for (told, largest) in [
            became(Became::Applied(Outcome::Applied(reply))),
            became(Became::Applied(Outcome::Retained(reply))),
            became(Became::Applied(Outcome::OutOfOrder { expected: 4 })),
            became(Became::Refused(CoreRefusal::PastStop)),
            became(Became::Unknown),
            (Told::Registered { epoch: 1, bounds }, register_largest),
            not(RegisterRefusal::SessionsFull),
            not(RegisterRefusal::Unknown),
            refused(NotTaken::Backpressure(Pressure::Output)),
            refused(NotTaken::NotLeader { leader: Some(2) }),
            refused(NotTaken::BoundsPending),
        ] {
            let mut out = vec![0; 1_024];
            let message = told.message(taker(Route::Direct)).unwrap();
            assert_eq!(message.encode(&mut out), Ok(told.length()), "{told:?}");
            assert!(told.length() <= largest, "{told:?}");
        }
    }

    /// Every outcome of the session table and of the container has its code.
    #[test]
    fn every_outcome_has_its_own_code() {
        let active = ActiveVersion::new(3, 2);
        let (active_service, active_schema) = versions(active).unwrap();
        let applied = Became::Applied;
        for (outcome, code) in [
            (applied(Outcome::Applied(b"a")), AnswerCode::Applied),
            (applied(Outcome::Retained(b"a")), AnswerCode::AppliedBefore),
            (applied(Outcome::Duplicate), AnswerCode::ReplyGone),
            (applied(Outcome::ReplyTooLarge), AnswerCode::ReplyTooLarge),
            (applied(Outcome::SessionExpired), AnswerCode::SessionExpired),
            (applied(Outcome::WindowFull), AnswerCode::WindowFull),
            (applied(Outcome::PayloadMismatch), AnswerCode::OtherCommand),
            (
                applied(Outcome::OutOfOrder { expected: 4 }),
                AnswerCode::OutOfOrder { expected: 4 },
            ),
            (
                Became::Refused(CoreRefusal::VersionInactive { active }),
                AnswerCode::VersionInactive {
                    active_service,
                    active_schema,
                },
            ),
            (Became::Refused(CoreRefusal::PastStop), AnswerCode::PastStop),
            (Became::Unknown, AnswerCode::Unknown),
        ] {
            assert_eq!(outcome.code(), code);
            assert_eq!(outcome.reply().is_empty(), !code.has_reply());
        }
        for (why, reason) in [
            (
                NotTaken::NotLeader { leader: Some(2) },
                NotProposed::NotLeader {
                    leader: ServerId::new(2),
                },
            ),
            (
                NotTaken::Backpressure(Pressure::Output),
                NotProposed::Backpressure,
            ),
            (
                NotTaken::VersionInactive {
                    required: None,
                    active,
                },
                NotProposed::VersionInactive {
                    required_service: 0,
                    active_service,
                    active_schema,
                },
            ),
            (NotTaken::Stopping, NotProposed::Stopping),
            (NotTaken::BoundsPending, NotProposed::BoundsPending),
        ] {
            assert_eq!(why.reason(), Some(reason));
            assert!(why.is_said());
        }
        for why in [NotTaken::Down, NotTaken::Malformed] {
            assert_eq!(why.reason(), None);
            assert!(!why.is_said());
        }
        let full = RegisterError::SessionsExhausted;
        let late = RegisterError::NotAfter { index: 1, last: 1 };
        assert_eq!(RegisterRefusal::from(full), RegisterRefusal::SessionsFull);
        assert_eq!(RegisterRefusal::from(late), RegisterRefusal::OutOfOrder);
    }
}
