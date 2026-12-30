// SPDX-License-Identifier: Apache-2.0

//! Drives a `PersistentNode` with the core's messages as values, over the
//! real frames: each message is encoded for it, and each frame that it
//! leaves is decoded. For the tests whose subject is not the frames.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests; no binary uses all of them"
)]

use std::cell::RefCell;

use karyos_archive::disk::Disk;
use karyos_cluster::Entry;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::Message as CoreMessage;
use karyos_cluster::custom::Message;
use karyos_cluster::driver::NodeId;
use karyos_cluster::node::{Delivery, Outbox, TimedMessage};
use karyos_cluster::output::{NodeOutput, OutputSizes};
use karyos_cluster::peer_codec::{
    AppendEntry, AppendHead, AppendReply, LARGEST_FRAME, PeerMessage, PreVote, PreVoteReply,
    ServerId, Vote, VoteReply, decode_frame, encode_append_frame, encode_frame,
};
use karyos_cluster::persistent::PersistentNode;
use karyos_cluster::service::ClusteredService;
use karyos_cluster::timed::ClockSample;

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
}

/// Runs `call` with an empty output, and decodes what it leaves.
fn decoded(
    out: &mut Outbox<TimedMessage>,
    call: impl FnOnce(&mut NodeOutput, &mut Outbox<TimedMessage>),
) {
    OUTPUT.with_borrow_mut(|output| {
        output.clear_peers();
        call(output, out);
        for (to, bytes) in output.peers() {
            let from = karyos_cluster::peer_frame::decode(bytes).unwrap().node;
            let from = NodeId::try_from(from).unwrap();
            out.push((to.get(), Delivery::Core(message(from, bytes))));
        }
    });
}

impl<S: ClusteredService + Clone, D: Disk + Clone> Values for PersistentNode<S, D> {
    fn tick_values(&mut self, sample: ClockSample, out: &mut Outbox<TimedMessage>) {
        decoded(out, |output, out| self.tick(sample, output, out).unwrap());
    }

    fn deliver_values(
        &mut self,
        from: NodeId,
        message: TimedMessage,
        out: &mut Outbox<TimedMessage>,
    ) {
        decoded(out, |output, out| match message {
            Delivery::Core(core) => {
                let taken = self.receive(server(from), &frame(from, &core), output, out);
                assert!(taken.is_ok() || self.stopped().is_some(), "{taken:?}");
            }
            message => self.deliver(from, message, output, out).unwrap(),
        });
    }
}
