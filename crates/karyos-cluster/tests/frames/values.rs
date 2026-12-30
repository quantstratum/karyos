// SPDX-License-Identifier: Apache-2.0

//! What a node with an output says to clients and for them, as values: a
//! reader of the templates 7 to 12 and a writer of them. The tests of the
//! crate itself use it too.

use karyos_cluster::DedupConfig;
use karyos_cluster::Request;
use karyos_cluster::backlog::Pressure;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::driver::NodeId;
use karyos_cluster::node::{Answer, Delivery, TimedMessage};
use karyos_cluster::output::NodeOutput;
use karyos_cluster::peer_codec::{
    AnswerCode, ForwardRegister, ForwardRequest, LARGEST_FRAME, NotProposed, PeerMessage,
    RegisterRefusal, RelayAnswer, RelayNotProposed, RelayRegisterRefused, RelayRegistered,
    ServerId, Token, decode_frame, encode_frame,
};
use karyos_cluster::service::{ActiveVersion, CoreRefusal};

/// A client's message or an answer to it, with the client's token.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientMessage {
    pub client: u64,
    pub token: Token,
    pub message: TimedMessage,
}

/// The value of `message`. `None` for one that is of no client.
pub fn value_of(message: &PeerMessage<'_>) -> Option<ClientMessage> {
    let (client, token, message) = match *message {
        PeerMessage::ForwardRegister(asked) => (asked.client, asked.token, Delivery::Register),
        PeerMessage::ForwardRequest(asked) => {
            let request = Request::new(
                asked.client,
                asked.epoch,
                asked.sequence,
                asked.lowest_unanswered,
            );
            let command = asked.command.to_vec();
            let message = Delivery::Request { request, command };
            (asked.client, asked.token, message)
        }
        PeerMessage::RelayRegistered(told) => {
            assert_eq!(told.generation, 0);
            let epoch = told.epoch;
            (told.client, told.token, Delivery::Registered { epoch })
        }
        PeerMessage::RelayRegisterRefused(told) => {
            assert_eq!(told.generation, 0);
            let message = match told.reason {
                RegisterRefusal::Unknown => Delivery::RegisterUnknown,
                _ => Delivery::RegisterRefused,
            };
            (told.client, told.token, message)
        }
        PeerMessage::RelayAnswer(told) => {
            assert_eq!(told.generation, 0);
            let reply = told.reply.to_vec();
            let answer = match told.code {
                AnswerCode::Applied => Answer::Applied(reply),
                AnswerCode::AppliedBefore => Answer::Retained(reply),
                AnswerCode::ReplyGone => Answer::Duplicate,
                AnswerCode::ReplyTooLarge => Answer::ReplyTooLarge,
                AnswerCode::SessionExpired => Answer::SessionExpired,
                AnswerCode::WindowFull => Answer::WindowFull,
                AnswerCode::OtherCommand => Answer::PayloadMismatch,
                AnswerCode::OutOfOrder { expected } => Answer::OutOfOrder { expected },
                AnswerCode::Unknown => Answer::Unknown,
                AnswerCode::PastStop => Answer::Refused(CoreRefusal::PastStop),
                AnswerCode::VersionInactive {
                    active_service,
                    active_schema,
                } => Answer::Refused(CoreRefusal::VersionInactive {
                    active: ActiveVersion::new(active_service.get(), active_schema.get()),
                }),
            };
            let request = Request::new(told.client, told.epoch, told.sequence, told.sequence);
            (
                told.client,
                told.token,
                Delivery::Answer { request, answer },
            )
        }
        PeerMessage::RelayNotProposed(told) => {
            assert_eq!(told.generation, 0);
            let message = match told.reason {
                NotProposed::NotLeader { leader } => Delivery::NotLeader {
                    leader: leader.map(ServerId::get),
                },
                // The bytes do not say of what.
                NotProposed::Backpressure => Delivery::Backpressure(Pressure::Output),
                _ => Delivery::NotLeader { leader: None },
            };
            (told.client, told.token, message)
        }
        _ => return None,
    };
    Some(ClientMessage {
        client,
        token,
        message,
    })
}

/// The answers of `output` to clients. Each names the client that it holds.
pub fn clients(output: &NodeOutput) -> Vec<ClientMessage> {
    let messages = output.clients().map(|(client, message)| {
        let value = value_of(&PeerMessage::decode(message).unwrap()).unwrap();
        assert_eq!(value.client, client);
        value
    });
    messages.collect()
}

/// What `output` has for other servers and is of clients, with the receiver.
/// Its node is server `own` of `cluster`.
pub fn shared(
    output: &NodeOutput,
    cluster: ClusterId,
    own: NodeId,
) -> Vec<(ServerId, ClientMessage)> {
    let own = ServerId::new(own).unwrap();
    output
        .peers()
        .filter_map(|(to, frame)| {
            let message = decode_frame(cluster, own, frame).unwrap();
            Some((to, value_of(&message)?))
        })
        .collect()
}

/// The frame of `sent` as server `own` of `cluster` would send it.
pub fn frame_of(sent: &ClientMessage, cluster: ClusterId, own: ServerId) -> Vec<u8> {
    let ClientMessage { client, token, .. } = *sent;
    let generation = 0;
    let refused = |reason| {
        PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
            client,
            token,
            generation,
            reason,
        })
    };
    let not_proposed = |reason| {
        PeerMessage::RelayNotProposed(RelayNotProposed {
            client,
            token,
            generation,
            reason,
        })
    };
    let bounds = DedupConfig::default();
    let message = match &sent.message {
        Delivery::Register => PeerMessage::ForwardRegister(ForwardRegister { client, token }),
        Delivery::Request { request, command } => PeerMessage::ForwardRequest(ForwardRequest {
            client: request.client,
            token,
            epoch: request.epoch,
            sequence: request.sequence,
            lowest_unanswered: request.lowest_unanswered,
            command,
        }),
        Delivery::Registered { epoch } => PeerMessage::RelayRegistered(RelayRegistered {
            client,
            token,
            generation,
            epoch: *epoch,
            ttl: bounds.ttl,
            sessions: bounds.sessions,
            window: bounds.window,
            response_bytes: bounds.response_bytes,
        }),
        Delivery::RegisterRefused => refused(RegisterRefusal::SessionsFull),
        Delivery::RegisterUnknown => refused(RegisterRefusal::Unknown),
        Delivery::Backpressure(_) => not_proposed(NotProposed::Backpressure),
        Delivery::NotLeader { leader } => not_proposed(NotProposed::NotLeader {
            leader: leader.and_then(ServerId::new),
        }),
        Delivery::Answer { request, answer } => {
            let (code, reply) = match answer {
                Answer::Applied(reply) => (AnswerCode::Applied, &reply[..]),
                Answer::Retained(reply) => (AnswerCode::AppliedBefore, &reply[..]),
                Answer::Duplicate => (AnswerCode::ReplyGone, &[][..]),
                Answer::ReplyTooLarge => (AnswerCode::ReplyTooLarge, &[][..]),
                Answer::SessionExpired => (AnswerCode::SessionExpired, &[][..]),
                Answer::WindowFull => (AnswerCode::WindowFull, &[][..]),
                Answer::PayloadMismatch => (AnswerCode::OtherCommand, &[][..]),
                Answer::Unknown => (AnswerCode::Unknown, &[][..]),
                Answer::OutOfOrder { expected } => (
                    AnswerCode::OutOfOrder {
                        expected: *expected,
                    },
                    &[][..],
                ),
                Answer::Refused(refusal) => panic!("no test sends {refusal:?}"),
            };
            PeerMessage::RelayAnswer(RelayAnswer {
                client: request.client,
                token,
                generation,
                epoch: request.epoch,
                sequence: request.sequence,
                code,
                reply,
            })
        }
        other => panic!("no client's: {other:?}"),
    };
    let mut out = vec![0; LARGEST_FRAME];
    let length = encode_frame(cluster, own, &message, &mut out).unwrap();
    out.truncate(length);
    out
}
