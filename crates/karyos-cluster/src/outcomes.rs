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

use karyos_codec::{ENVELOPE_LENGTH, Template, VAR_HEADER_LENGTH};

use crate::Request;
use crate::backlog::Pressure;
use crate::driver::NodeId;
use crate::node::{Answer, Delivery, Outbox};
use crate::peer_codec::{
    FORWARD_REGISTER, FORWARD_REQUEST, MAX_TAIL, RELAY_ANSWER, RELAY_NOT_PROPOSED,
    RELAY_REGISTER_REFUSED, RELAY_REGISTERED, Token,
};
use crate::peer_frame::PEER_HEADER_LEN;
use crate::service::{ActiveVersion, Envelope};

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
    /// The answer of server `own`, which answers with a message. `None`
    /// where it says nothing.
    pub(crate) const fn message<M>(self, own: NodeId) -> Option<Delivery<M>> {
        match self {
            Self::Down | Self::Malformed => None,
            Self::NotLeader { leader } => Some(Delivery::NotLeader { leader }),
            Self::Backpressure(pressure) => Some(Delivery::Backpressure(pressure)),
            // It leads: the client tries again there.
            Self::BoundsPending => Some(Delivery::NotLeader { leader: Some(own) }),
            Self::VersionInactive { .. } | Self::Stopping => {
                Some(Delivery::NotLeader { leader: None })
            }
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
    /// The room that a message of schema 7 with `length` bytes takes.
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

/// The length in schema 7 of `message`, an answer to a client.
pub(crate) fn length<M>(message: &Delivery<M>) -> usize {
    match message {
        Delivery::Registered { .. } => fixed(&RELAY_REGISTERED),
        Delivery::RegisterRefused | Delivery::RegisterUnknown => fixed(&RELAY_REGISTER_REFUSED),
        Delivery::Answer { answer, .. } => answer_length(answer.reply().len()),
        _ => fixed(&RELAY_NOT_PROPOSED),
    }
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
    fn unknown<M>(self) -> Delivery<M> {
        match self {
            Self::Register(_) => Delivery::RegisterUnknown,
            Self::Request(client, epoch, sequence) => Delivery::Answer {
                request: Request::new(client, epoch, sequence, sequence),
                answer: Answer::Unknown,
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
    /// `message` for server `to`, of a node that sends values.
    fn send(&mut self, to: NodeId, message: Delivery<M>);

    /// Whether a message of schema 7 with `length` bytes has room.
    fn fits(&self, destination: Destination, length: usize) -> bool;

    /// `message` for `taker`. One that must not be lost has asked for its
    /// room before.
    fn answer(&mut self, taker: Taker, message: Delivery<M>);

    /// `envelope` of this server's own client `taker`, for the leader.
    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>);
}

/// `envelope` as its client sent it.
pub(crate) fn message_of<M>(envelope: &Envelope<'_>) -> Delivery<M> {
    match *envelope {
        Envelope::Request { request, command } => Delivery::Request {
            request,
            command: command.to_vec(),
        },
        // A client sends nothing else.
        _ => Delivery::Register,
    }
}

/// A harness's outbox has room for everything.
impl<M> Sink<M> for Outbox<Delivery<M>> {
    fn send(&mut self, to: NodeId, message: Delivery<M>) {
        self.push((to, message));
    }

    fn fits(&self, _: Destination, _: usize) -> bool {
        true
    }

    fn answer(&mut self, taker: Taker, message: Delivery<M>) {
        // A harness's client has a node's number.
        let Ok(client) = NodeId::try_from(taker.client) else {
            return;
        };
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
    }

    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>) {
        if let Ok(client) = NodeId::try_from(taker.client) {
            self.push((
                leader,
                Delivery::Forward {
                    client,
                    message: Box::new(message_of(envelope)),
                },
            ));
        }
    }
}

/// No room at all: what a node owes when it closes stays in its [`Kept`].
pub(crate) struct NoRoom;

impl<M> Sink<M> for NoRoom {
    fn send(&mut self, _: NodeId, _: Delivery<M>) {}

    fn fits(&self, _: Destination, _: usize) -> bool {
        false
    }

    fn answer(&mut self, _: Taker, _: Delivery<M>) {}

    fn forward(&mut self, _: NodeId, _: Taker, _: &Envelope<'_>) {}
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
            let message = waiter.key.unknown();
            *full = *full || !out.fits(destination, length(&message));
            if !*full {
                out.answer(waiter.taker, message);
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

    /// Whether another server's answer of `length` bytes goes to this
    /// server's clients now, and that it does.
    pub(crate) fn relays<M>(&mut self, length: usize, out: &dyn Sink<M>) -> bool {
        let waits = self.waits(Destination::Clients);
        let goes = !(waits && self.relayed) && out.fits(Destination::Clients, length);
        self.relayed |= goes && waits;
        goes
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
    use crate::cluster_identity::ClusterId;
    use crate::custom::Message;
    use crate::peer_codec::{
        AnswerCode, ForwardRegister, ForwardRequest, LARGEST_FRAME, NotProposed, PeerMessage,
        RegisterRefusal, RelayAnswer, RelayNotProposed, RelayRegisterRefused, RelayRegistered,
        ServerId, encode_frame,
    };

    /// Each value takes the room of the frame that will have it.
    #[test]
    fn a_value_takes_the_room_of_its_frame() {
        let (client, token, generation) = (9, Token([1; 16]), 1);
        let request = Request::new(client, 1, 1, 1);
        let bytes = &[7; 300][..];
        let answer = |code, reply| {
            PeerMessage::RelayAnswer(RelayAnswer {
                client,
                token,
                generation,
                epoch: 1,
                sequence: 1,
                code,
                reply,
            })
        };
        let refusal = |reason| {
            PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
                client,
                token,
                generation,
                reason,
            })
        };
        let value = |answer| length::<Message>(&Delivery::Answer { request, answer });
        let registered = PeerMessage::RelayRegistered(RelayRegistered {
            client,
            token,
            generation,
            epoch: 1,
            ttl: 1,
            sessions: 1,
            window: 1,
            response_bytes: 1,
        });
        let not_proposed = PeerMessage::RelayNotProposed(RelayNotProposed {
            client,
            token,
            generation,
            reason: NotProposed::Backpressure,
        });
        let forwarded = PeerMessage::ForwardRequest(ForwardRequest {
            client,
            token,
            epoch: 1,
            sequence: 1,
            lowest_unanswered: 1,
            command: bytes,
        });
        let register = PeerMessage::ForwardRegister(ForwardRegister { client, token });
        let command = bytes;
        let pressure = Pressure::Output;
        for (at, (length, frame)) in [
            (
                value(Answer::Applied(bytes.to_vec())),
                answer(AnswerCode::Applied, bytes),
            ),
            (value(Answer::Unknown), answer(AnswerCode::Unknown, &[])),
            (
                Pending::Request(client, 1, 1).largest_answer(300),
                answer(AnswerCode::Applied, bytes),
            ),
            (Pending::Register(client).largest_answer(300), registered),
            (
                length::<Message>(&Delivery::Registered { epoch: 1 }),
                registered,
            ),
            (
                length::<Message>(&Delivery::RegisterUnknown),
                refusal(RegisterRefusal::Unknown),
            ),
            (
                length::<Message>(&Delivery::RegisterRefused),
                refusal(RegisterRefusal::SessionsFull),
            ),
            (
                length::<Message>(&Delivery::Backpressure(pressure)),
                not_proposed,
            ),
            (
                length::<Message>(&Delivery::NotLeader { leader: None }),
                not_proposed,
            ),
            (
                length_of(&Envelope::Request { request, command }),
                forwarded,
            ),
            (length_of(&Envelope::Register { client }), register),
        ]
        .into_iter()
        .enumerate()
        {
            let mut out = vec![0; LARGEST_FRAME];
            let server = ServerId::new(1).unwrap();
            let encoded = encode_frame(ClusterId([7; 32]), server, &frame, &mut out).unwrap();
            assert_eq!(Destination::Servers.room(length), RECORD + encoded, "{at}");
            assert_eq!(
                Destination::Clients.room(length),
                RECORD + encoded - PEER_HEADER_LEN,
                "{at}"
            );
        }
    }
}
