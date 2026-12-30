// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of schema 7 version 1, `vectors.txt`. A session other
//! than the codec's author derived them from the note's text alone, without
//! this code (quantstratum-docs: karyos/design/cluster-peer-codec.md
//! section 7). One vector per line, `#` for comments:
//!
//! ```text
//! ok  <id> | <bytes> | <Template> <field>=<value> ...
//! bad <id> | <bytes> | <Error> [<field>]
//! ```
//!
//! - `<bytes>` is the whole frame: pieces separated by spaces, each hex or
//!   `pat:N`, N bytes where byte i is i mod 256.
//! - The fields have the note's names and order, all of them. A number is
//!   decimal, a boolean 0 or 1. Bytes are hex, `pat:N` or `empty`, joined
//!   by `+`. The entries of an append are
//!   `entries=[term/event_time/payload_length/reserved,...]`.
//! - `<Error>` is a `CodecError`, or `FrameLength`, `FrameHeader`,
//!   `FrameIdentity` or `FrameSender`, or `any` where several faults of
//!   the last group of checks, the values, compete.
//!
//! The cluster's identity is 32 bytes of `0x07`, and the transport saw
//! server 1.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test vectors, as ADR-0007 allows in tests"
)]

use super::*;

const VECTORS: &str = include_str!("vectors.txt");
const CLUSTER: ClusterId = ClusterId([0x07; 32]);

/// A field's value, as the wire has it.
#[derive(Debug, PartialEq, Eq)]
enum Value {
    Number(u64),
    Bytes(Vec<u8>),
    Entries(Vec<[u64; 4]>),
}

type Fields = Vec<(&'static str, Value)>;

/// Bytes as the file writes them, in pieces separated by `separator`.
fn bytes(text: &str, separator: char) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in text.split(separator).filter(|piece| !piece.is_empty()) {
        if let Some(count) = piece.strip_prefix("pat:") {
            let count: usize = count.parse().unwrap();
            assert!(count <= LARGEST_FRAME + 1, "{piece}");
            out.extend((0..count).map(|at| (at % 256) as u8));
        } else if piece != "empty" {
            assert!(
                piece.len().is_multiple_of(2) && piece.is_ascii(),
                "odd hex {piece}"
            );
            out.extend(
                piece
                    .as_bytes()
                    .chunks(2)
                    .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap()),
            );
        }
    }
    out
}

/// `text` read as a value of the kind of `like`.
fn value(text: &str, like: &Value) -> Value {
    match like {
        Value::Number(_) => Value::Number(text.parse().unwrap()),
        Value::Bytes(_) => Value::Bytes(bytes(text, '+')),
        Value::Entries(_) => {
            let list = text.strip_prefix('[').unwrap().strip_suffix(']').unwrap();
            let entry = |entry: &str| {
                let numbers: Vec<u64> = entry.split('/').map(|n| n.parse().unwrap()).collect();
                numbers.try_into().unwrap()
            };
            Value::Entries(
                list.split(',')
                    .filter(|entry| !entry.is_empty())
                    .map(entry)
                    .collect(),
            )
        }
    }
}

/// The name of `message`'s template and its wire fields by the note's names.
fn fields(message: &PeerMessage<'_>) -> (&'static str, Fields) {
    use Value::{Bytes, Entries, Number};
    let token = |token: Token| Bytes(token.0.to_vec());
    match *message {
        PeerMessage::PreVote(m) => (
            "PreVote",
            vec![
                ("term", Number(m.term)),
                ("last_index", Number(m.last_index)),
                ("last_term", Number(m.last_term)),
                ("round", Number(m.round)),
            ],
        ),
        PeerMessage::PreVoteReply(m) => (
            "PreVoteReply",
            vec![
                ("term", Number(m.term)),
                ("round", Number(m.round)),
                ("granted", Number(m.granted.into())),
            ],
        ),
        PeerMessage::Vote(m) => (
            "Vote",
            vec![
                ("term", Number(m.term)),
                ("last_index", Number(m.last_index)),
                ("last_term", Number(m.last_term)),
            ],
        ),
        PeerMessage::VoteReply(m) => (
            "VoteReply",
            vec![
                ("term", Number(m.term)),
                ("granted", Number(m.granted.into())),
            ],
        ),
        PeerMessage::Append(m) => {
            let entries = m
                .entries
                .iter()
                .map(|entry| [entry.term, entry.event_time, entry.payload.len() as u64, 0])
                .collect();
            (
                "Append",
                vec![
                    ("term", Number(m.head.term)),
                    ("prev_index", Number(m.head.prev_index)),
                    ("prev_term", Number(m.head.prev_term)),
                    ("commit", Number(m.head.commit)),
                    ("epoch", Number(m.head.epoch)),
                    ("entries", Entries(entries)),
                    ("payloads", Bytes(m.entries.payloads().to_vec())),
                ],
            )
        }
        PeerMessage::AppendReply(m) => {
            let (outcome, index, hint) = match m.outcome {
                AppendOutcome::Accepted { index } => (1, index, 0),
                AppendOutcome::Rejected { probe, hint } => (2, probe, hint),
            };
            (
                "AppendReply",
                vec![
                    ("term", Number(m.term)),
                    ("epoch", Number(m.epoch)),
                    ("outcome", Number(outcome)),
                    ("index", Number(index)),
                    ("hint", Number(hint)),
                ],
            )
        }
        PeerMessage::ForwardRegister(m) => (
            "ForwardRegister",
            vec![("client", Number(m.client)), ("token", token(m.token))],
        ),
        PeerMessage::ForwardRequest(m) => (
            "ForwardRequest",
            vec![
                ("client", Number(m.client)),
                ("token", token(m.token)),
                ("epoch", Number(m.epoch)),
                ("sequence", Number(m.sequence)),
                ("lowest_unanswered", Number(m.lowest_unanswered)),
                ("command", Bytes(m.command.to_vec())),
            ],
        ),
        PeerMessage::RelayRegistered(m) => (
            "RelayRegistered",
            vec![
                ("client", Number(m.client)),
                ("token", token(m.token)),
                ("generation", Number(m.generation)),
                ("epoch", Number(m.epoch)),
                ("ttl", Number(m.ttl)),
                ("sessions", Number(m.sessions.into())),
                ("window", Number(m.window.into())),
                ("response_bytes", Number(m.response_bytes.into())),
            ],
        ),
        PeerMessage::RelayRegisterRefused(m) => {
            let reason = match m.reason {
                RegisterRefusal::SessionsFull => 1,
                RegisterRefusal::OutOfOrder => 2,
                RegisterRefusal::PastStop => 3,
                RegisterRefusal::Unknown => 4,
            };
            (
                "RelayRegisterRefused",
                vec![
                    ("client", Number(m.client)),
                    ("token", token(m.token)),
                    ("generation", Number(m.generation)),
                    ("reason", Number(reason)),
                ],
            )
        }
        PeerMessage::RelayAnswer(m) => {
            let (code, expected, service, schema) = match m.code {
                AnswerCode::Applied => (1, 0, 0, 0),
                AnswerCode::AppliedBefore => (2, 0, 0, 0),
                AnswerCode::ReplyGone => (3, 0, 0, 0),
                AnswerCode::ReplyTooLarge => (4, 0, 0, 0),
                AnswerCode::SessionExpired => (5, 0, 0, 0),
                AnswerCode::WindowFull => (6, 0, 0, 0),
                AnswerCode::OtherCommand => (7, 0, 0, 0),
                AnswerCode::OutOfOrder { expected } => (8, expected, 0, 0),
                AnswerCode::VersionInactive {
                    active_service,
                    active_schema,
                } => (9, 0, active_service.get(), active_schema.get()),
                AnswerCode::PastStop => (10, 0, 0, 0),
                AnswerCode::Unknown => (11, 0, 0, 0),
            };
            (
                "RelayAnswer",
                vec![
                    ("client", Number(m.client)),
                    ("token", token(m.token)),
                    ("generation", Number(m.generation)),
                    ("epoch", Number(m.epoch)),
                    ("sequence", Number(m.sequence)),
                    ("code", Number(code)),
                    ("expected", Number(expected)),
                    ("active_service", Number(service.into())),
                    ("active_schema", Number(schema.into())),
                    ("reply", Bytes(m.reply.to_vec())),
                ],
            )
        }
        PeerMessage::RelayNotProposed(m) => {
            let (reason, leader, required, service, schema) = match m.reason {
                NotProposed::NotLeader { leader } => {
                    (1, leader.map_or(0, |leader| leader.get().into()), 0, 0, 0)
                }
                NotProposed::Backpressure => (2, 0, 0, 0, 0),
                NotProposed::VersionInactive {
                    required_service,
                    active_service,
                    active_schema,
                } => (
                    3,
                    0,
                    required_service,
                    active_service.get(),
                    active_schema.get(),
                ),
                NotProposed::Stopping => (4, 0, 0, 0, 0),
                NotProposed::BoundsPending => (5, 0, 0, 0, 0),
            };
            (
                "RelayNotProposed",
                vec![
                    ("client", Number(m.client)),
                    ("token", token(m.token)),
                    ("generation", Number(m.generation)),
                    ("reason", Number(reason)),
                    ("leader", Number(leader)),
                    ("required_service", Number(required.into())),
                    ("active_service", Number(service.into())),
                    ("active_schema", Number(schema.into())),
                ],
            )
        }
        PeerMessage::SnapshotPart(m) => (
            "SnapshotPart",
            vec![
                ("transfer", Number(m.transfer)),
                ("term", Number(m.term)),
                ("base_index", Number(m.base_index)),
                ("base_term", Number(m.base_term)),
                ("total", Number(m.total)),
                ("offset", Number(m.offset)),
                ("digest", Number(m.digest.into())),
                ("part_crc", Number(m.part_crc.into())),
                ("bytes", Bytes(m.bytes.to_vec())),
            ],
        ),
        PeerMessage::SnapshotStatus(m) => {
            let (next_offset, state, reason) = match m.state {
                TransferState::Receiving { next_offset } => (next_offset, 1, 0),
                TransferState::Complete { next_offset } => (next_offset, 2, 0),
                TransferState::Refused(refusal) => match refusal {
                    TransferRefusal::AboveLimit => (0, 3, 1),
                    TransferRefusal::Mismatch => (0, 3, 2),
                    TransferRefusal::NotNeeded => (0, 3, 3),
                    TransferRefusal::Unreadable => (0, 3, 4),
                    TransferRefusal::Storage => (0, 3, 5),
                    TransferRefusal::NoTransfer { offset } => (offset, 3, 6),
                    TransferRefusal::TimedOut => (0, 3, 7),
                    TransferRefusal::Busy => (0, 3, 8),
                },
            };
            (
                "SnapshotStatus",
                vec![
                    ("transfer", Number(m.transfer)),
                    ("term", Number(m.term)),
                    ("base_index", Number(m.base_index)),
                    ("base_term", Number(m.base_term)),
                    ("next_offset", Number(next_offset)),
                    ("state", Number(state)),
                    ("reason", Number(reason)),
                ],
            )
        }
    }
}

/// The name and the field of an error, as the file writes them.
fn named(error: FrameError) -> (&'static str, Option<&'static str>) {
    match error {
        FrameError::Length { .. } => ("FrameLength", None),
        FrameError::Header => ("FrameHeader", None),
        FrameError::Identity { .. } => ("FrameIdentity", None),
        FrameError::Sender { .. } => ("FrameSender", None),
        FrameError::Message(error) => match error {
            CodecError::Truncated { .. } => ("Truncated", None),
            CodecError::UnsupportedSchema { .. } => ("UnsupportedSchema", None),
            CodecError::MessageLength { .. } => ("MessageLength", None),
            CodecError::InvalidEnum { field, .. } => ("InvalidEnum", Some(field)),
            CodecError::InvalidBool { field, .. } => ("InvalidBool", Some(field)),
            CodecError::LengthOutOfRange { field, .. } => ("LengthOutOfRange", Some(field)),
            CodecError::CountOverLimit { group, .. } => ("CountOverLimit", Some(group)),
            CodecError::ValueOutOfRange { field } => ("ValueOutOfRange", Some(field)),
            other => panic!("an error that schema 7 does not have: {other}"),
        },
    }
}

/// Checks one line; returns the template of an `ok` vector.
fn check(line: &str) -> Option<&'static str> {
    let mut columns = line.split('|').map(str::trim);
    let (Some(head), Some(frame), Some(expected), None) = (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) else {
        panic!("not three columns: {line:.80}");
    };
    let (kind, id) = head.split_once(' ').unwrap();
    let frame = bytes(frame, ' ');
    let server = ServerId::new(1).unwrap();
    let decoded = decode_frame(CLUSTER, server, &frame);
    let mut words = expected.split_whitespace();
    match kind {
        "ok" => {
            let message = decoded.unwrap_or_else(|error| panic!("{id}: {error}"));
            let (name, found) = fields(&message);
            assert_eq!(words.next(), Some(name), "{id}");
            for (field, found) in found {
                let (key, text) = words.next().unwrap().split_once('=').unwrap();
                assert_eq!(key, field, "{id}");
                assert!(value(text, &found) == found, "{id}: {field}");
            }
            assert_eq!(words.next(), None, "{id}");
            let mut out = vec![0xEE; frame.len()];
            assert_eq!(
                encode_frame(CLUSTER, server, &message, &mut out),
                Ok(frame.len()),
                "{id} encode"
            );
            assert!(out == frame, "{id} encodes to other bytes");
            Some(name)
        }
        "bad" => {
            let error = match decoded {
                Ok(message) => panic!("{id} decodes to {:?}", fields(&message).0),
                Err(error) => error,
            };
            let wanted = (words.next().unwrap(), words.next());
            assert_eq!(words.next(), None, "{id}");
            if wanted != ("any", None) {
                assert_eq!(named(error), wanted, "{id}: {error}");
            }
            None
        }
        _ => panic!("neither ok nor bad: {line:.80}"),
    }
}

#[test]
fn the_golden_vectors_decode_encode_and_refuse_as_stated() {
    let mut seen = std::collections::BTreeSet::new();
    let mut ids = std::collections::BTreeSet::new();
    let mut refused = 0;
    for line in VECTORS.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id = line.split_whitespace().nth(1);
        assert!(ids.insert(id), "{id:?} is there twice");
        match check(line) {
            Some(name) => {
                seen.insert(name);
            }
            None => refused += 1,
        }
    }
    assert_eq!(seen.len(), 14, "a template has no vector: only {seen:?}");
    // So that a vector that is lost, or not read, fails.
    assert_eq!((ids.len() - refused, refused), (109, 429));
}

/// The reader itself, on lines made from this encoder's output, which are
/// no golden vectors.
#[test]
fn the_reader_of_the_vectors_accepts_and_rejects() {
    let head = AppendHead {
        term: 2,
        prev_index: 0,
        prev_term: 0,
        commit: 0,
        epoch: 1,
    };
    let payload: Vec<u8> = (0..300).map(|at| (at % 256) as u8).collect();
    let entry = AppendEntry {
        term: 1,
        event_time: 5,
        payload: &payload,
    };
    let mut out = [0; 512];
    let server = ServerId::new(1).unwrap();
    let length = encode_append_frame(CLUSTER, server, &head, [entry], &mut out).unwrap();
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let before = hex(&out[..length - 300]);
    let good = format!(
        "ok S-1 | {before} pat:300 | Append term=2 prev_index=0 prev_term=0 commit=0 epoch=1 entries=[1/5/300/0] payloads=pat:256+pat:44"
    );
    assert_eq!(check(&good), Some("Append"));
    let bad = format!("bad S-2 | {before} pat:299 | MessageLength");
    assert_eq!(check(&bad), None);
    for (from, to) in [
        ("entries=[1/5/300/0]", "entries=[1/6/300/0]"),
        ("epoch=1", "epoch=2"),
        ("pat:44", "pat:45"),
        ("term=2 prev", "prev"),
        (" pat:300", " pat:299"),
        ("Append", "Vote"),
    ] {
        let line = good.replacen(from, to, 1);
        assert_ne!(line, good);
        assert!(std::panic::catch_unwind(|| check(&line)).is_err(), "{line}");
    }
    let line = bad.replace("MessageLength", "Truncated");
    assert!(std::panic::catch_unwind(|| check(&line)).is_err());
}
