// SPDX-License-Identifier: Apache-2.0

//! Drives a `PersistentNode` with values, over the real frames: each message
//! of the core is encoded for it, and each frame that it leaves is decoded.
//! What is a client's has a token, which every answer must bring back. For the
//! tests whose subject is neither the frames nor the room in an output.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests; no binary uses all of them"
)]

mod values;

use std::cell::RefCell;

use karyos_archive::disk::Disk;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::Message as CoreMessage;
use karyos_cluster::custom::Message;
use karyos_cluster::driver::NodeId;
use karyos_cluster::node::{Delivery, Outbox, TimedMessage};
use karyos_cluster::output::{NodeOutput, OutputSizes};
use karyos_cluster::peer_codec::{
    AppendEntry, AppendHead, AppendReply, LARGEST_FRAME, PeerMessage, PreVote, PreVoteReply,
    ServerId, Token, Vote, VoteReply, decode_frame, encode_append_frame, encode_frame,
};
use karyos_cluster::persistent::{
    ClientError, Closing, Left, NotTaken, PersistentNode, ReceiveError,
};
use karyos_cluster::service::ClusteredService;
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{Entry, LogError};

#[allow(unused_imports, reason = "not every binary makes frames of its own")]
pub use values::{ClientMessage, frame_of};

/// The cluster of every node that is driven here.
pub const CLUSTER: ClusterId = ClusterId([7; 32]);

pub fn server(id: NodeId) -> ServerId {
    ServerId::new(id).unwrap()
}

/// The frame of `message`, a core's message of server `from`.
pub fn frame(from: NodeId, message: &Message) -> Vec<u8> {
    let mut out = vec![0; LARGEST_FRAME];
    let from = server(from);
    let message = match message.core {
        CoreMessage::Append {
            term,
            prev_index,
            prev_term,
            commit,
            epoch,
            ..
        } => {
            let head = AppendHead {
                term,
                prev_index,
                prev_term,
                commit,
                epoch,
            };
            let entries = message.entries.iter().map(|entry| AppendEntry {
                term: entry.term,
                event_time: entry.event_time,
                payload: &entry.payload,
            });
            let length = encode_append_frame(CLUSTER, from, &head, entries, &mut out).unwrap();
            out.truncate(length);
            return out;
        }
        CoreMessage::PreVote {
            term,
            last_index,
            last_term,
            round,
        } => PeerMessage::PreVote(PreVote {
            term,
            last_index,
            last_term,
            round,
        }),
        CoreMessage::PreVoteReply {
            term,
            granted,
            round,
        } => PeerMessage::PreVoteReply(PreVoteReply {
            term,
            round,
            granted,
        }),
        CoreMessage::Vote {
            term,
            last_index,
            last_term,
        } => PeerMessage::Vote(Vote {
            term,
            last_index,
            last_term,
        }),
        CoreMessage::VoteReply { term, granted } => {
            PeerMessage::VoteReply(VoteReply { term, granted })
        }
        CoreMessage::AppendReply {
            term,
            outcome,
            epoch,
        } => PeerMessage::AppendReply(AppendReply {
            term,
            epoch,
            outcome,
        }),
    };
    let length = encode_frame(CLUSTER, from, &message, &mut out).unwrap();
    out.truncate(length);
    out
}

/// The core's message in `frame`, which server `from` sent.
pub fn message(from: NodeId, frame: &[u8]) -> Message {
    let mut entries = Vec::new();
    let core = match decode_frame(CLUSTER, server(from), frame).unwrap() {
        PeerMessage::PreVote(message) => CoreMessage::PreVote {
            term: message.term,
            last_index: message.last_index,
            last_term: message.last_term,
            round: message.round,
        },
        PeerMessage::PreVoteReply(message) => CoreMessage::PreVoteReply {
            term: message.term,
            granted: message.granted,
            round: message.round,
        },
        PeerMessage::Vote(message) => CoreMessage::Vote {
            term: message.term,
            last_index: message.last_index,
            last_term: message.last_term,
        },
        PeerMessage::VoteReply(message) => CoreMessage::VoteReply {
            term: message.term,
            granted: message.granted,
        },
        PeerMessage::AppendReply(message) => CoreMessage::AppendReply {
            term: message.term,
            outcome: message.outcome,
            epoch: message.epoch,
        },
        PeerMessage::Append(append) => {
            entries = (append.head.prev_index + 1..)
                .zip(append.entries.iter())
                .map(|(index, entry)| Entry {
                    index,
                    term: entry.term,
                    event_time: entry.event_time,
                    payload: entry.payload.to_vec(),
                })
                .collect();
            CoreMessage::Append {
                term: append.head.term,
                prev_index: append.head.prev_index,
                prev_term: append.head.prev_term,
                entries: entries.len() as u64,
                commit: append.head.commit,
                epoch: append.head.epoch,
            }
        }
        other => panic!("no message of a core: {other:?}"),
    };
    Message { core, entries }
}

/// The number of the one client.
pub const CLIENT: NodeId = 9;

thread_local! {
    static OUTPUT: RefCell<NodeOutput> = RefCell::new(
        NodeOutput::try_new(OutputSizes::least(5, LARGEST_FRAME).unwrap()).unwrap(),
    );
}

/// The calls of a `PersistentNode` with values in and out. Every output has
/// room, and a frame is always taken.
pub trait Values {
    fn tick_values(&mut self, sample: ClockSample, out: &mut Outbox<TimedMessage>);
    fn deliver_values(
        &mut self,
        from: NodeId,
        message: TimedMessage,
        out: &mut Outbox<TimedMessage>,
    );
    /// Closes the node, with all that it owes in `out`.
    fn close_values(self, out: &mut Outbox<TimedMessage>) -> Result<(), LogError>;
}

/// The token of `client`'s registration, or of its request `sequence`.
pub fn token(client: u64, sequence: Option<u64>) -> Token {
    let mut token = [0xa5; 16];
    token[..8].copy_from_slice(&client.to_le_bytes());
    token[8..].copy_from_slice(
        &sequence
            .map_or(u64::MAX, |sequence| !sequence)
            .to_le_bytes(),
    );
    Token(token)
}

/// The token that belongs to `message` of `client` or for it. `None` for a
/// refusal, which does not say of what.
fn token_of(client: u64, message: &TimedMessage) -> Option<Token> {
    match message {
        Delivery::Request { request, .. } | Delivery::Answer { request, .. } => {
            Some(token(client, Some(request.sequence)))
        }
        Delivery::NotLeader { .. } | Delivery::Backpressure(_) => None,
        _ => Some(token(client, None)),
    }
}

/// The number of the client and the value of `sent`, with its token checked.
fn value(sent: &ClientMessage) -> (NodeId, TimedMessage) {
    if let Some(token) = token_of(sent.client, &sent.message) {
        assert_eq!(sent.token, token, "{:?}", sent.message);
    }
    (sent.client.try_into().unwrap(), sent.message.clone())
}

/// What `call` leaves for clients, theirs and others', in an empty output
/// first.
fn decoded(
    out: &mut Outbox<TimedMessage>,
    call: impl FnOnce(&mut NodeOutput) -> Option<TimedMessage>,
) {
    OUTPUT.with_borrow_mut(|output| {
        output.clear_peers();
        output.clear_clients();
        let refused = call(output);
        out.extend(refused.map(|message| (CLIENT, message)));
        out.extend(values::clients(output).iter().map(value));
        let from = output.peers().next().map(|(_, bytes)| {
            let from = karyos_cluster::peer_frame::decode(bytes).unwrap().node;
            NodeId::try_from(from).unwrap()
        });
        let shared = from.map(|from| values::shared(output, CLUSTER, from));
        for (to, sent) in shared.iter().flatten() {
            let (client, message) = value(sent);
            let message = Box::new(message);
            let message = match *message {
                Delivery::Register | Delivery::Request { .. } => {
                    Delivery::Forward { client, message }
                }
                _ => Delivery::Relay { client, message },
            };
            out.push((to.get(), message));
        }
        for (to, bytes) in output.peers() {
            let from = from.unwrap();
            let sent = decode_frame(CLUSTER, server(from), bytes).unwrap();
            if values::value_of(&sent).is_none() {
                out.push((to.get(), Delivery::Core(message(from, bytes))));
            }
        }
    });
}

impl<S: ClusteredService + Clone, D: Disk + Clone> Values for PersistentNode<S, D> {
    fn tick_values(&mut self, sample: ClockSample, out: &mut Outbox<TimedMessage>) {
        decoded(out, |output| {
            let _ = self.tick(sample, output).unwrap();
            None
        });
    }

    fn deliver_values(
        &mut self,
        from: NodeId,
        message: TimedMessage,
        out: &mut Outbox<TimedMessage>,
    ) {
        decoded(out, |output| match message {
            Delivery::Core(core) => {
                let taken = self.receive(server(from), &frame(from, &core), output);
                assert!(taken.is_ok() || self.stopped().is_some(), "{taken:?}");
                None
            }
            Delivery::Register => {
                assert_eq!(from, CLIENT);
                let client = u64::from(from);
                refusal(self.register(client, token(client, None), output))
            }
            Delivery::Request { request, command } => {
                let token = token(request.client, Some(request.sequence));
                refusal(self.request(request, token, &command, output))
            }
            Delivery::Forward { client, message } | Delivery::Relay { client, message } => {
                let client = u64::from(client);
                let message = ClientMessage {
                    client,
                    token: token_of(client, &message).unwrap_or(token(client, None)),
                    message: *message,
                };
                let frame = values::frame_of(&message, CLUSTER, server(from));
                match self.receive(server(from), &frame, output) {
                    Ok(_) | Err(ReceiveError::Down) => None,
                    Err(error) => panic!("{error}"),
                }
            }
            other => panic!("nothing that this node takes: {other:?}"),
        });
    }

    fn close_values(self, out: &mut Outbox<TimedMessage>) -> Result<(), LogError> {
        let mut closing: Closing = self.close();
        decoded(out, |output| {
            assert_eq!(closing.drain(output), Left::default());
            None
        });
        closing.finish()
    }
}

/// The refusal of a client's message, as the harness's node says it.
fn refusal(taken: Result<Left, ClientError>) -> Option<TimedMessage> {
    match taken {
        Ok(_) | Err(ClientError::NotTaken(NotTaken::Down | NotTaken::Malformed)) => None,
        Err(ClientError::NotTaken(NotTaken::NotLeader { leader })) => {
            Some(Delivery::NotLeader { leader })
        }
        Err(ClientError::NotTaken(NotTaken::Backpressure(pressure))) => {
            Some(Delivery::Backpressure(pressure))
        }
        Err(error) => panic!("{error}"),
    }
}
