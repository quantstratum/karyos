// SPDX-License-Identifier: Apache-2.0

//! Schema 7's rules on both sides. The messages that a rule refuses are
//! built from the note's offsets by [`raw`], not by the encoder. The
//! vectors of another session are in [`super::golden`].

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use proptest::prelude::*;

use super::*;

const MAX: u64 = u64::MAX;
const OWN: ClusterId = ClusterId([0x07; 32]);

fn server(id: u32) -> ServerId {
    ServerId::new(id).unwrap()
}

/// A message of `template` with `block` and what follows it, its length
/// field right.
fn raw(template_id: u16, block: &[u8], after: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [7, template_id, 1, block.len() as u16] {
        out.extend(value.to_le_bytes());
    }
    out.extend(((12 + block.len() + after.len()) as u32).to_le_bytes());
    out.extend(block);
    out.extend(after);
    out
}

/// `bytes` with the `width` bytes at block offset `at` set to `value`.
fn with(bytes: &[u8], at: usize, width: usize, value: u64) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[12 + at..12 + at + width].copy_from_slice(&value.to_le_bytes()[..width]);
    out
}

fn encoded(message: &PeerMessage<'_>) -> Vec<u8> {
    let mut out = vec![0; APPEND.max_length as usize];
    let length = message.encode(&mut out).unwrap();
    out.truncate(length);
    out
}

fn encoded_append(head: &AppendHead, entries: &[AppendEntry<'_>]) -> Vec<u8> {
    let mut out = vec![0; APPEND.max_length as usize];
    let length = encode_append(head, entries.iter().copied(), &mut out).unwrap();
    out.truncate(length);
    out
}

const TOKEN: Token = Token([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
const HEAD: AppendHead = AppendHead {
    term: 9,
    prev_index: 20,
    prev_term: 7,
    commit: 19,
    epoch: 3,
};

fn entry(term: u64, payload: &[u8]) -> AppendEntry<'_> {
    AppendEntry {
        term,
        event_time: 1000 + term,
        payload,
    }
}

fn active() -> (NonZeroU32, NonZeroU16) {
    (NonZeroU32::new(6).unwrap(), NonZeroU16::new(2).unwrap())
}

fn answer(code: AnswerCode, reply: &[u8]) -> RelayAnswer<'_> {
    RelayAnswer {
        client: 40,
        token: TOKEN,
        generation: 0,
        epoch: 5,
        sequence: 6,
        code,
        reply,
    }
}

fn not_proposed(reason: NotProposed) -> RelayNotProposed {
    RelayNotProposed {
        client: 40,
        token: TOKEN,
        generation: 1,
        reason,
    }
}

fn part(bytes: &[u8]) -> SnapshotPart<'_> {
    SnapshotPart {
        transfer: 1,
        term: 9,
        base_index: 100,
        base_term: 8,
        total: 2_000_000,
        offset: 10,
        digest: 0xAABB_CCDD,
        part_crc: 0x1122_3344,
        bytes,
    }
}

fn status(state: TransferState) -> SnapshotStatus {
    SnapshotStatus {
        transfer: 1,
        term: 9,
        base_index: 100,
        base_term: 8,
        state,
    }
}

const PRE_VOTE_SAMPLE: PreVote = PreVote {
    term: 9,
    last_index: 20,
    last_term: 7,
    round: 3,
};
const VOTE_SAMPLE: Vote = Vote {
    term: 9,
    last_index: 20,
    last_term: 7,
};
const REQUEST_SAMPLE: ForwardRequest<'static> = ForwardRequest {
    client: 40,
    token: TOKEN,
    epoch: 5,
    sequence: 6,
    lowest_unanswered: 7,
    command: b"command",
};
const REGISTERED: RelayRegistered = RelayRegistered {
    client: 40,
    token: TOKEN,
    generation: 0,
    epoch: 5,
    ttl: 60,
    sessions: 64,
    window: 64,
    response_bytes: 8192,
};

/// At least one message of each template, with every code and reason. The
/// append is `append`'s.
fn samples(append: &[u8]) -> Vec<PeerMessage<'_>> {
    let (active_service, active_schema) = active();
    let mut all = vec![
        PeerMessage::PreVote(PRE_VOTE_SAMPLE),
        PeerMessage::PreVoteReply(PreVoteReply {
            term: 5,
            round: 3,
            granted: true,
        }),
        PeerMessage::PreVoteReply(PreVoteReply {
            term: 0,
            round: 0,
            granted: false,
        }),
        PeerMessage::Vote(VOTE_SAMPLE),
        PeerMessage::VoteReply(VoteReply {
            term: 9,
            granted: true,
        }),
        PeerMessage::decode(append).unwrap(),
        PeerMessage::ForwardRegister(ForwardRegister {
            client: 40,
            token: TOKEN,
        }),
        PeerMessage::ForwardRequest(REQUEST_SAMPLE),
        PeerMessage::RelayRegistered(REGISTERED),
        PeerMessage::SnapshotPart(part(b"part")),
    ];
    for outcome in [
        AppendOutcome::Accepted { index: 20 },
        AppendOutcome::Rejected { probe: 20, hint: 4 },
    ] {
        all.push(PeerMessage::AppendReply(AppendReply {
            term: 9,
            epoch: 3,
            outcome,
        }));
    }
    for reason in [
        RegisterRefusal::SessionsFull,
        RegisterRefusal::OutOfOrder,
        RegisterRefusal::PastStop,
        RegisterRefusal::Unknown,
    ] {
        all.push(PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
            client: 40,
            token: TOKEN,
            generation: 2,
            reason,
        }));
    }
    for (code, reply) in [
        (AnswerCode::Applied, &b"reply"[..]),
        (AnswerCode::Applied, b""),
        (AnswerCode::AppliedBefore, b"reply"),
        (AnswerCode::AppliedBefore, b""),
        (AnswerCode::ReplyGone, b""),
        (AnswerCode::ReplyTooLarge, b""),
        (AnswerCode::SessionExpired, b""),
        (AnswerCode::WindowFull, b""),
        (AnswerCode::OtherCommand, b""),
        (AnswerCode::OutOfOrder { expected: 0 }, b""),
        (
            AnswerCode::VersionInactive {
                active_service,
                active_schema,
            },
            b"",
        ),
        (AnswerCode::PastStop, b""),
        (AnswerCode::Unknown, b""),
    ] {
        all.push(PeerMessage::RelayAnswer(answer(code, reply)));
    }
    for reason in [
        NotProposed::NotLeader { leader: None },
        NotProposed::NotLeader {
            leader: ServerId::new(u32::MAX),
        },
        NotProposed::Backpressure,
        NotProposed::VersionInactive {
            required_service: 0,
            active_service,
            active_schema,
        },
        NotProposed::Stopping,
        NotProposed::BoundsPending,
    ] {
        all.push(PeerMessage::RelayNotProposed(not_proposed(reason)));
    }
    for state in [
        TransferState::Receiving { next_offset: 0 },
        TransferState::Complete { next_offset: 0 },
        TransferState::Complete { next_offset: MAX },
        TransferState::Refused(TransferRefusal::AboveLimit),
        TransferState::Refused(TransferRefusal::Mismatch),
        TransferState::Refused(TransferRefusal::NotNeeded),
        TransferState::Refused(TransferRefusal::Unreadable),
        TransferState::Refused(TransferRefusal::Storage),
        TransferState::Refused(TransferRefusal::NoTransfer { offset: 1 }),
        TransferState::Refused(TransferRefusal::TimedOut),
        TransferState::Refused(TransferRefusal::Busy),
    ] {
        all.push(PeerMessage::SnapshotStatus(status(state)));
    }
    all
}

fn sample_append() -> Vec<u8> {
    encoded_append(&HEAD, &[entry(7, b"abc"), entry(8, b""), entry(9, b"de")])
}

/// The first encoded sample of `template`.
fn sample(template: u16) -> Vec<u8> {
    let append = sample_append();
    samples(&append)
        .iter()
        .map(encoded)
        .find(|bytes| bytes[2..4] == template.to_le_bytes())
        .unwrap()
}

fn refused_value(field: &'static str) -> CodecError {
    CodecError::ValueOutOfRange { field }
}

#[test]
fn every_template_code_and_reason_round_trips() {
    let append = sample_append();
    let mut seen = [false; 15];
    for message in samples(&append) {
        let bytes = encoded(&message);
        assert_eq!(PeerMessage::decode(&bytes), Ok(message));
        seen[usize::from(bytes[2])] = true;
    }
    assert!(seen[1..].iter().all(|seen| *seen), "{seen:?}");
}

/// Every field is where the note's table has it.
#[test]
fn the_fields_are_at_the_offsets_of_the_note() {
    let append = sample_append();
    let le = |parts: &[(u64, usize)]| -> Vec<u8> {
        parts
            .iter()
            .flat_map(|(value, width)| value.to_le_bytes()[..*width].to_vec())
            .collect()
    };
    let token = |before: &[(u64, usize)], after: &[(u64, usize)]| {
        [le(before), TOKEN.0.to_vec(), le(after)].concat()
    };
    let rows: [(u16, Vec<u8>, &[u8]); 14] = [
        (1, le(&[(9, 8), (20, 8), (7, 8), (3, 8)]), b""),
        (2, le(&[(5, 8), (3, 8), (1, 1)]), b""),
        (3, le(&[(9, 8), (20, 8), (7, 8)]), b""),
        (4, le(&[(9, 8), (1, 1)]), b""),
        (5, le(&[(9, 8), (20, 8), (7, 8), (19, 8), (3, 8)]), &[]),
        (6, le(&[(9, 8), (3, 8), (1, 1), (20, 8), (0, 8)]), b""),
        (7, token(&[(40, 8)], &[]), b""),
        (
            8,
            token(&[(40, 8)], &[(5, 8), (6, 8), (7, 8)]),
            b"\x07\x00command",
        ),
        (
            9,
            token(
                &[(40, 8)],
                &[(0, 8), (5, 8), (60, 8), (64, 4), (64, 4), (8192, 4)],
            ),
            b"",
        ),
        (10, token(&[(40, 8)], &[(2, 8), (1, 1)]), b""),
        (
            11,
            token(
                &[(40, 8)],
                &[(0, 8), (5, 8), (6, 8), (1, 1), (0, 8), (0, 4), (0, 2)],
            ),
            b"reply",
        ),
        (
            12,
            token(
                &[(40, 8)],
                &[(1, 8), (1, 1), (0, 8), (0, 4), (0, 4), (0, 2)],
            ),
            b"",
        ),
        (
            13,
            le(&[
                (1, 8),
                (9, 8),
                (100, 8),
                (8, 8),
                (2_000_000, 8),
                (10, 8),
                (0xAABB_CCDD, 4),
                (0x1122_3344, 4),
            ]),
            b"part",
        ),
        (
            14,
            le(&[(1, 8), (9, 8), (100, 8), (8, 8), (0, 8), (1, 1), (0, 1)]),
            b"",
        ),
    ];
    for (template, block, after) in rows {
        let after = if template == 5 {
            [
                le(&[(24, 2), (3, 2)]),
                le(&[(7, 8), (1007, 8), (3, 4), (0, 4)]),
                le(&[(8, 8), (1008, 8), (0, 4), (0, 4)]),
                le(&[(9, 8), (1009, 8), (2, 4), (0, 4)]),
                b"abcde".to_vec(),
            ]
            .concat()
        } else {
            after.to_vec()
        };
        assert_eq!(
            sample(template),
            raw(template, &block, &after),
            "template {template}"
        );
    }
    // The fields that only one code uses.
    let (active_service, active_schema) = active();
    let codes = encoded(&PeerMessage::RelayAnswer(answer(
        AnswerCode::VersionInactive {
            active_service,
            active_schema,
        },
        b"",
    )));
    assert_eq!(codes[12 + 48..], le(&[(9, 1), (0, 8), (6, 4), (2, 2)]));
    let expected = AnswerCode::OutOfOrder { expected: 77 };
    let codes = encoded(&PeerMessage::RelayAnswer(answer(expected, b"")));
    assert_eq!(codes[12 + 48..], le(&[(8, 1), (77, 8), (0, 4), (0, 2)]));
    let codes = encoded(&PeerMessage::RelayNotProposed(not_proposed(
        NotProposed::VersionInactive {
            required_service: 8,
            active_service,
            active_schema,
        },
    )));
    assert_eq!(
        codes[12 + 32..],
        le(&[(3, 1), (0, 8), (8, 4), (6, 4), (2, 2)])
    );
    let codes = encoded(&PeerMessage::RelayNotProposed(not_proposed(
        NotProposed::NotLeader {
            leader: ServerId::new(3),
        },
    )));
    assert_eq!(
        codes[12 + 32..],
        le(&[(1, 1), (3, 8), (0, 4), (0, 4), (0, 2)])
    );
    assert_eq!(PeerMessage::decode(&append).unwrap(), samples(&append)[5]);
}

#[test]
fn each_value_rule_refuses_on_decode() {
    // The template, the block offset, the width, the value, the field.
    let rows: &[(u16, usize, usize, u64, &str)] = &[
        (1, 0, 8, 0, "term"),
        (1, 0, 8, MAX, "term"),
        (1, 8, 8, MAX, "last_index"),
        (1, 16, 8, MAX, "last_term"),
        (1, 8, 8, 0, "last_term"),
        (1, 16, 8, 0, "last_term"),
        (1, 16, 8, 10, "last_term"),
        (2, 0, 8, 0, "term"),
        (2, 0, 8, MAX, "term"),
        (3, 0, 8, 0, "term"),
        (3, 0, 8, MAX, "term"),
        (3, 8, 8, MAX, "last_index"),
        (3, 16, 8, MAX, "last_term"),
        (3, 8, 8, 0, "last_term"),
        (3, 16, 8, 0, "last_term"),
        (3, 16, 8, 10, "last_term"),
        (4, 0, 8, MAX, "term"),
        (5, 0, 8, 0, "term"),
        (5, 0, 8, MAX, "term"),
        (5, 8, 8, MAX, "prev_index"),
        (5, 8, 8, MAX - 3, "prev_index"),
        (5, 8, 8, 0, "prev_term"),
        (5, 16, 8, MAX, "prev_term"),
        (5, 16, 8, 0, "prev_term"),
        (5, 16, 8, 10, "prev_term"),
        (5, 24, 8, MAX, "commit"),
        // The entries: the first is at block offset 44.
        (5, 44, 8, 0, "term"),
        (5, 44, 8, 6, "term"),
        (5, 44, 8, 9, "term"),
        (5, 92, 8, 10, "term"),
        (5, 92, 8, MAX, "term"),
        (5, 60, 4, 2, "payload_length"),
        (5, 60, 4, 4, "payload_length"),
        (5, 60, 4, 65_582, "payload_length"),
        (5, 60, 4, 0xFFFF_FFFF, "payload_length"),
        (5, 64, 4, 1, "reserved"),
        (5, 112, 4, 1 << 24, "reserved"),
        (6, 0, 8, MAX, "term"),
        (6, 17, 8, MAX, "index"),
        (6, 25, 8, 1, "hint"),
        (7, 0, 8, 0, "client"),
        (8, 0, 8, 0, "client"),
        (8, 24, 8, 0, "epoch"),
        (8, 40, 8, 8, "lowest_unanswered"),
        (9, 0, 8, 0, "client"),
        (9, 32, 8, 0, "epoch"),
        (9, 40, 8, 0, "ttl"),
        (9, 48, 4, 0, "sessions"),
        (9, 52, 4, 0, "window"),
        (9, 56, 4, 0, "response_bytes"),
        (9, 56, 4, 1_048_577, "response_bytes"),
        (10, 0, 8, 0, "client"),
        (11, 0, 8, 0, "client"),
        (11, 32, 8, 0, "epoch"),
        (11, 49, 8, 1, "expected"),
        (11, 57, 4, 1, "active_service"),
        (11, 61, 2, 1, "active_schema"),
        (12, 0, 8, 0, "client"),
        (12, 33, 8, 1 << 32, "leader"),
        (12, 33, 8, MAX, "leader"),
        (12, 41, 4, 1, "required_service"),
        (12, 45, 4, 1, "active_service"),
        (12, 49, 2, 1, "active_schema"),
        (13, 0, 8, 0, "transfer"),
        (13, 8, 8, 0, "term"),
        (13, 8, 8, MAX, "term"),
        (13, 16, 8, 0, "base_index"),
        (13, 16, 8, MAX, "base_index"),
        (13, 24, 8, 0, "base_term"),
        (13, 24, 8, MAX, "base_term"),
        (13, 24, 8, 10, "base_term"),
        (13, 32, 8, 0, "total"),
        (13, 32, 8, 13, "offset"),
        (13, 40, 8, 1_999_997, "offset"),
        (13, 40, 8, MAX - 1, "offset"),
        (14, 8, 8, MAX, "term"),
        (14, 16, 8, MAX, "base_index"),
        (14, 24, 8, MAX, "base_term"),
        (14, 41, 1, 1, "reason"),
    ];
    for &(template, at, width, value, field) in rows {
        let bytes = with(&sample(template), at, width, value);
        assert_eq!(
            PeerMessage::decode(&bytes),
            Err(refused_value(field)),
            "template {template}, {value} at {at}"
        );
    }
}

/// The values next to those that the rules refuse.
#[test]
fn the_values_beside_each_rule_are_accepted() {
    /// An offset in the block, a width and a value.
    type Change = (usize, usize, u64);
    let rows: &[(u16, &[Change])] = &[
        (1, &[(0, 8, MAX - 1), (8, 8, MAX - 1), (16, 8, MAX - 1)]),
        (1, &[(8, 8, 0), (16, 8, 0)]),
        (1, &[(24, 8, MAX)]),
        (2, &[(0, 8, 0), (16, 1, 0)]),
        (4, &[(0, 8, 0)]),
        // The last implicit index is `u64::MAX - 1`.
        (5, &[(8, 8, MAX - 4)]),
        (5, &[(8, 8, 0), (16, 8, 0)]),
        (5, &[(24, 8, MAX - 1), (32, 8, MAX)]),
        (5, &[(52, 8, MAX), (76, 8, 0)]),
        (6, &[(0, 8, 0), (8, 8, MAX), (17, 8, 0)]),
        (6, &[(16, 1, 2), (17, 8, 0), (25, 8, MAX - 1)]),
        (8, &[(32, 8, MAX), (40, 8, MAX)]),
        (8, &[(32, 8, MAX - 1), (40, 8, MAX)]),
        (8, &[(32, 8, 0), (40, 8, 1)]),
        (9, &[(56, 4, 1_048_576), (24, 8, MAX)]),
        (12, &[(33, 8, 0)]),
        (12, &[(33, 8, 0xFFFF_FFFF)]),
        (13, &[(0, 8, MAX), (32, 8, 14)]),
        (13, &[(24, 8, 9)]),
        (13, &[(32, 8, MAX), (40, 8, MAX - 4)]),
        // The rules of a part do not hold for a status.
        (14, &[(0, 8, 0), (8, 8, 0), (16, 8, 0)]),
        (14, &[(24, 8, 10), (32, 8, MAX)]),
    ];
    for (template, changes) in rows {
        let bytes = changes
            .iter()
            .fold(sample(*template), |bytes, &(at, width, value)| {
                with(&bytes, at, width, value)
            });
        let message = PeerMessage::decode(&bytes)
            .unwrap_or_else(|error| panic!("template {template}, {changes:?}: {error}"));
        assert_eq!(encoded(&message), bytes, "template {template}, {changes:?}");
    }
}

#[test]
fn a_code_outside_its_list_is_an_invalid_enum_or_bool() {
    for (template, at, field, most) in [
        (6, 16, "outcome", 2),
        (10, 32, "reason", 4),
        (11, 48, "code", 11),
        (12, 32, "reason", 5),
        (14, 40, "state", 3),
    ] {
        for value in [0, most + 1, 255] {
            assert_eq!(
                PeerMessage::decode(&with(&sample(template), at, 1, value)),
                Err(CodecError::InvalidEnum { field, value }),
                "template {template}"
            );
        }
    }
    for (template, at) in [(2, 16), (4, 8)] {
        for value in [2, 255] {
            assert_eq!(
                PeerMessage::decode(&with(&sample(template), at, 1, value.into())),
                Err(CodecError::InvalidBool {
                    field: "granted",
                    value
                })
            );
        }
    }
}

/// Each code of an answer against each field that only one code uses.
#[test]
fn an_unused_field_of_any_code_is_refused_unless_zero() {
    let base = encoded(&PeerMessage::RelayAnswer(answer(AnswerCode::Applied, b"")));
    for code in 1..=11 {
        let bytes = with(&base, 48, 1, code);
        let used = |field: &str| match code {
            8 => field == "expected",
            9 => field.starts_with("active"),
            _ => false,
        };
        let bytes = if code == 9 {
            with(&with(&bytes, 57, 4, 1), 61, 2, 1)
        } else {
            bytes
        };
        assert!(PeerMessage::decode(&bytes).is_ok(), "code {code}");
        for (at, width, field) in [
            (49, 8, "expected"),
            (57, 4, "active_service"),
            (61, 2, "active_schema"),
        ] {
            let expected = if used(field) {
                Ok(())
            } else {
                Err(refused_value(field))
            };
            let decoded = PeerMessage::decode(&with(&bytes, at, width, 5)).map(|_| ());
            assert_eq!(decoded, expected, "code {code}, {field}");
        }
    }
    let inactive = with(&with(&with(&base, 48, 1, 9), 57, 4, 1), 61, 2, 1);
    for (at, width, field) in [(57, 4, "active_service"), (61, 2, "active_schema")] {
        assert_eq!(
            PeerMessage::decode(&with(&inactive, at, width, 0)),
            Err(refused_value(field))
        );
    }

    let base = sample(12);
    for reason in 1..=5 {
        let bytes = with(&base, 32, 1, reason);
        let bytes = if reason == 3 {
            with(&with(&bytes, 45, 4, 1), 49, 2, 1)
        } else {
            bytes
        };
        for (at, width, field) in [
            (33, 8, "leader"),
            (41, 4, "required_service"),
            (45, 4, "active_service"),
            (49, 2, "active_schema"),
        ] {
            let expected = if (reason == 1) == (field == "leader") && (reason == 1 || reason == 3) {
                Ok(())
            } else {
                Err(refused_value(field))
            };
            let decoded = PeerMessage::decode(&with(&bytes, at, width, 5)).map(|_| ());
            assert_eq!(decoded, expected, "reason {reason}, {field}");
        }
    }
    let inactive = with(&with(&with(&base, 32, 1, 3), 45, 4, 1), 49, 2, 1);
    for (at, width, field) in [(45, 4, "active_service"), (49, 2, "active_schema")] {
        assert_eq!(
            PeerMessage::decode(&with(&inactive, at, width, 0)),
            Err(refused_value(field))
        );
    }
}

/// Every state and reason, with and without an offset.
#[test]
fn a_status_has_a_reason_only_when_refused_and_an_offset_only_for_reason_6() {
    let base = sample(14);
    for state in 1..=3 {
        for reason in 0..=9 {
            for offset in [0, 1, MAX] {
                let bytes = with(
                    &with(&with(&base, 40, 1, state), 41, 1, reason),
                    32,
                    8,
                    offset,
                );
                let expected = match (state, reason, offset) {
                    (1 | 2, 0, _) => Ok(()),
                    (1 | 2, _, _) => Err(refused_value("reason")),
                    (_, 0 | 9, _) => Err(CodecError::InvalidEnum {
                        field: "reason",
                        value: reason,
                    }),
                    (_, 6, 0) => Err(refused_value("next_offset")),
                    (_, 6, _) | (_, _, 0) => Ok(()),
                    _ => Err(refused_value("next_offset")),
                };
                assert_eq!(
                    PeerMessage::decode(&bytes).map(|_| ()),
                    expected,
                    "state {state}, reason {reason}, offset {offset}"
                );
            }
        }
    }
}

#[test]
fn a_reply_without_a_code_for_it_is_too_long() {
    let refused = CodecError::LengthOutOfRange {
        field: "reply",
        length: 5,
        min: 0,
        max: 0,
    };
    let base = sample(11);
    for code in 3..=11 {
        let bytes = with(&base, 48, 1, code);
        let bytes = if code == 9 {
            with(&with(&bytes, 57, 4, 1), 61, 2, 1)
        } else {
            bytes
        };
        assert_eq!(PeerMessage::decode(&bytes), Err(refused), "code {code}");
    }
    let mut out = [0; 128];
    let message = answer(AnswerCode::Unknown, b"reply");
    assert_eq!(message.encode(&mut out), Err(refused));
    assert_eq!(out[8..12], [0; 4]);
}

/// What the types do not already exclude is refused by the encoder too,
/// and leaves no message in a buffer that held one.
#[test]
fn each_value_rule_refuses_on_encode() {
    let vote = |term, last_index, last_term| {
        PeerMessage::Vote(Vote {
            term,
            last_index,
            last_term,
        })
    };
    let reply = |term, granted| {
        PeerMessage::PreVoteReply(PreVoteReply {
            term,
            round: 0,
            granted,
        })
    };
    let outcome = |outcome| {
        PeerMessage::AppendReply(AppendReply {
            term: 1,
            epoch: 0,
            outcome,
        })
    };
    let request = |change: fn(&mut ForwardRequest<'_>)| {
        let mut message = REQUEST_SAMPLE;
        change(&mut message);
        PeerMessage::ForwardRequest(message)
    };
    let registered = |change: fn(&mut RelayRegistered)| {
        let mut message = REGISTERED;
        change(&mut message);
        PeerMessage::RelayRegistered(message)
    };
    let snapshot = |change: fn(&mut SnapshotPart<'_>)| {
        let mut message = part(b"part");
        change(&mut message);
        PeerMessage::SnapshotPart(message)
    };
    let rows = [
        (vote(0, 0, 0), "term"),
        (vote(MAX, 1, 1), "term"),
        (vote(2, MAX, 1), "last_index"),
        (vote(2, 1, MAX), "last_term"),
        (vote(2, 0, 1), "last_term"),
        (vote(2, 1, 0), "last_term"),
        (vote(2, 1, 3), "last_term"),
        (
            PeerMessage::PreVote(PreVote {
                last_index: 0,
                ..PRE_VOTE_SAMPLE
            }),
            "last_term",
        ),
        (
            PeerMessage::PreVote(PreVote {
                term: 0,
                last_index: 0,
                last_term: 0,
                ..PRE_VOTE_SAMPLE
            }),
            "term",
        ),
        (reply(0, true), "term"),
        (reply(MAX, false), "term"),
        (
            PeerMessage::VoteReply(VoteReply {
                term: MAX,
                granted: false,
            }),
            "term",
        ),
        (outcome(AppendOutcome::Accepted { index: MAX }), "index"),
        (
            outcome(AppendOutcome::Rejected {
                probe: MAX,
                hint: 0,
            }),
            "index",
        ),
        (
            outcome(AppendOutcome::Rejected {
                probe: 0,
                hint: MAX,
            }),
            "hint",
        ),
        (
            PeerMessage::ForwardRegister(ForwardRegister {
                client: 0,
                token: TOKEN,
            }),
            "client",
        ),
        (request(|m| m.client = 0), "client"),
        (request(|m| m.epoch = 0), "epoch"),
        (request(|m| m.lowest_unanswered = 8), "lowest_unanswered"),
        (registered(|m| m.client = 0), "client"),
        (registered(|m| m.epoch = 0), "epoch"),
        (registered(|m| m.ttl = 0), "ttl"),
        (registered(|m| m.sessions = 0), "sessions"),
        (registered(|m| m.window = 0), "window"),
        (registered(|m| m.response_bytes = 0), "response_bytes"),
        (
            registered(|m| m.response_bytes = 1_048_577),
            "response_bytes",
        ),
        (
            PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
                client: 0,
                token: TOKEN,
                generation: 0,
                reason: RegisterRefusal::Unknown,
            }),
            "client",
        ),
        (
            PeerMessage::RelayAnswer(RelayAnswer {
                client: 0,
                ..answer(AnswerCode::Unknown, b"")
            }),
            "client",
        ),
        (
            PeerMessage::RelayAnswer(RelayAnswer {
                epoch: 0,
                ..answer(AnswerCode::Unknown, b"")
            }),
            "epoch",
        ),
        (
            PeerMessage::RelayNotProposed(RelayNotProposed {
                client: 0,
                ..not_proposed(NotProposed::Stopping)
            }),
            "client",
        ),
        (snapshot(|m| m.transfer = 0), "transfer"),
        // These two break a rule between two fields as well, which the
        // encoder checks first.
        (snapshot(|m| m.term = 0), "base_term"),
        (snapshot(|m| m.total = 0), "offset"),
        (snapshot(|m| m.base_index = 0), "base_index"),
        (snapshot(|m| m.base_term = 0), "base_term"),
        (snapshot(|m| m.base_term = 10), "base_term"),
        (snapshot(|m| m.total = 13), "offset"),
        (snapshot(|m| m.offset = MAX), "offset"),
        (
            PeerMessage::SnapshotStatus(SnapshotStatus {
                base_index: MAX,
                ..status(TransferState::Receiving { next_offset: 1 })
            }),
            "base_index",
        ),
        (
            PeerMessage::SnapshotStatus(status(TransferState::Refused(
                TransferRefusal::NoTransfer { offset: 0 },
            ))),
            "next_offset",
        ),
    ];
    let mut out = [0u8; 256];
    for (message, field) in rows {
        encode_frame(
            OWN,
            server(1),
            &PeerMessage::PreVote(PRE_VOTE_SAMPLE),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            encode_frame(OWN, server(1), &message, &mut out),
            Err(refused_value(field)),
            "{message:?}"
        );
        assert_eq!(out[56..60], [0; 4], "{message:?}");
    }
}

#[test]
fn an_append_that_breaks_a_rule_leaves_no_message() {
    let long = vec![0u8; MAX_ENTRY_PAYLOAD + 1];
    let most = &long[..MAX_ENTRY_PAYLOAD];
    let head = |change: fn(&mut AppendHead)| {
        let mut head = HEAD;
        change(&mut head);
        head
    };
    let over = CodecError::CountOverLimit {
        group: "entries",
        count: 65,
        max: 64,
    };
    let rows: Vec<(AppendHead, Vec<AppendEntry<'_>>, CodecError)> = vec![
        (head(|h| h.term = 0), vec![], refused_value("term")),
        (head(|h| h.term = MAX), vec![], refused_value("term")),
        (
            head(|h| h.prev_index = 0),
            vec![],
            refused_value("prev_term"),
        ),
        (
            head(|h| h.prev_term = 0),
            vec![],
            refused_value("prev_term"),
        ),
        (
            head(|h| h.prev_term = 10),
            vec![],
            refused_value("prev_term"),
        ),
        (head(|h| h.commit = MAX), vec![], refused_value("commit")),
        (
            head(|h| h.prev_index = MAX),
            vec![],
            refused_value("prev_index"),
        ),
        (
            head(|h| h.prev_index = MAX - 1),
            vec![entry(9, b"")],
            refused_value("prev_index"),
        ),
        (HEAD, vec![entry(6, b"")], refused_value("term")),
        (HEAD, vec![entry(10, b"")], refused_value("term")),
        (
            HEAD,
            vec![entry(9, b""), entry(8, b"")],
            refused_value("term"),
        ),
        // An entry of term 0 at index 1.
        (
            head(|h| (h.prev_index, h.prev_term) = (0, 0)),
            vec![entry(0, b"")],
            refused_value("term"),
        ),
        (HEAD, vec![entry(9, &long)], refused_value("payload_length")),
        (
            HEAD,
            vec![entry(9, most); 16],
            CodecError::LengthOutOfRange {
                field: "payloads",
                length: 16 * MAX_ENTRY_PAYLOAD,
                min: 0,
                max: MAX_TAIL,
            },
        ),
        (HEAD, vec![entry(9, b""); 65], over),
    ];
    let mut out = vec![0u8; LARGEST_FRAME];
    for (head, entries, expected) in rows {
        encode_append(&HEAD, [entry(9, b"xyz")], &mut out).unwrap();
        assert_eq!(
            encode_append(&head, entries.iter().copied(), &mut out),
            Err(expected),
            "{head:?}"
        );
        assert_eq!(out[8..12], [0; 4], "{head:?}");
    }
    // An endless iterator ends at the first entry over the limit.
    assert_eq!(
        encode_append(&HEAD, core::iter::repeat(entry(9, b"")), &mut out),
        Err(over)
    );
    // Without room no byte of a payload is copied.
    let entries = [entry(9, b"\xEE\xEE\xEE"); 2];
    let whole = encoded_append(&HEAD, &entries).len();
    for capacity in 0..whole {
        let mut short = vec![0u8; capacity];
        assert!(matches!(
            encode_append(&HEAD, entries, &mut short),
            Err(CodecError::Truncated { .. })
        ));
        assert!(!short.contains(&0xEE), "capacity {capacity}");
    }
}

#[test]
fn an_append_has_0_to_64_entries_and_1_mib_of_payload() {
    for count in [0, 1, 64] {
        let entries = vec![entry(9, b"payload"); count];
        let bytes = encoded_append(&HEAD, &entries);
        assert_eq!(
            Some(bytes.len() + PEER_HEADER_LEN),
            append_frame_length(count, 7 * count)
        );
        let PeerMessage::Append(append) = PeerMessage::decode(&bytes).unwrap() else {
            panic!("not an append");
        };
        assert_eq!(append.head, HEAD);
        assert_eq!(append.entries.len(), count);
        assert_eq!(append.entries.is_empty(), count == 0);
        assert_eq!(append.entries.iter().collect::<Vec<_>>(), entries);
    }
    // The largest message: 64 entries that fill the tail.
    let payload = vec![0x5A; MAX_TAIL / 64];
    let entries = vec![entry(9, &payload); 64];
    let largest = encoded_append(&HEAD, &entries);
    assert_eq!(largest.len(), APPEND.max_length as usize);
    let PeerMessage::Append(append) = PeerMessage::decode(&largest).unwrap() else {
        panic!("not an append");
    };
    assert_eq!(append.entries.payloads().len(), MAX_TAIL);
    assert!(append.entries.iter().eq(entries.iter().copied()));
    // The longest payload of one entry.
    let payload = vec![0x5A; MAX_ENTRY_PAYLOAD];
    let bytes = encoded_append(&HEAD, &[entry(9, &payload)]);
    assert_eq!(bytes.len() + PEER_HEADER_LEN, LEAST_LARGEST_FRAME);
    assert!(PeerMessage::decode(&bytes).is_ok());

    assert_eq!(append_frame_length(0, 0), Some(104));
    assert_eq!(append_frame_length(64, MAX_TAIL), Some(LARGEST_FRAME));
    assert_eq!(append_frame_length(65, 0), None);
    assert_eq!(append_frame_length(1, MAX_TAIL + 1), None);
    assert_eq!(append_frame_length(usize::MAX, usize::MAX), None);
}

#[test]
fn the_group_of_an_append_is_checked_against_its_bounds_and_the_input() {
    let bytes = sample_append();
    // The group's header is at block offset 40.
    let count = |count| CodecError::CountOverLimit {
        group: "entries",
        count,
        max: 64,
    };
    assert_eq!(
        PeerMessage::decode(&with(&bytes, 42, 2, 65)),
        Err(count(65))
    );
    assert_eq!(
        PeerMessage::decode(&with(&bytes, 42, 2, 0xFFFF)),
        Err(count(65_535))
    );
    assert!(matches!(
        PeerMessage::decode(&with(&bytes, 42, 2, 64)),
        Err(CodecError::Truncated { .. })
    ));
    for length in [0, 23, 25] {
        assert_eq!(
            PeerMessage::decode(&with(&bytes, 40, 2, length)),
            Err(CodecError::UnsupportedSchema {
                schema: 7,
                template: 5,
                version: 1
            })
        );
    }
    // One entry less: its header is read as payload.
    assert_eq!(
        PeerMessage::decode(&with(&bytes, 42, 2, 2)),
        Err(refused_value("payload_length"))
    );
    // A heartbeat with a tail.
    let mut heartbeat = encoded_append(&HEAD, &[]);
    assert!(PeerMessage::decode(&heartbeat).is_ok());
    heartbeat.push(0);
    heartbeat[8] += 1;
    assert_eq!(
        PeerMessage::decode(&heartbeat),
        Err(refused_value("payload_length"))
    );
}

#[test]
fn a_tail_is_measured_against_its_bounds_and_the_message_against_its_own() {
    let block = |template: u16| sample(template)[12..].to_vec();
    // Room of the message left, the tail one byte too long.
    let mut after = vec![24, 0, 0, 0];
    after.resize(4 + MAX_TAIL + 1, 0);
    assert_eq!(
        PeerMessage::decode(&raw(5, &block(5)[..40], &after)),
        Err(CodecError::LengthOutOfRange {
            field: "payloads",
            length: MAX_TAIL + 1,
            min: 0,
            max: MAX_TAIL,
        })
    );
    // The message itself too long: that comes first.
    for (template, length) in [(11, 63), (13, 56)] {
        let block = &block(template)[..length];
        let most = vec![1; MAX_TAIL];
        let bytes = raw(template, block, &most);
        let message = PeerMessage::decode(&bytes).unwrap();
        assert_eq!(encoded(&message), bytes);
        let over = raw(template, block, &vec![1; MAX_TAIL + 1]);
        assert_eq!(
            PeerMessage::decode(&over),
            Err(CodecError::MessageLength {
                declared: over.len() as u32,
                actual: over.len(),
            })
        );
    }
    assert_eq!(
        PeerMessage::decode(&raw(13, &block(13)[..56], b"")),
        Err(CodecError::LengthOutOfRange {
            field: "bytes",
            length: 0,
            min: 1,
            max: MAX_TAIL,
        })
    );
    let command = vec![3; MAX_COMMAND];
    let largest = PeerMessage::ForwardRequest(ForwardRequest {
        command: &command,
        ..REQUEST_SAMPLE
    });
    let bytes = encoded(&largest);
    assert_eq!(bytes.len(), FORWARD_REQUEST.max_length as usize);
    assert_eq!(PeerMessage::decode(&bytes), Ok(largest));
}

/// Two faults in one message: the earlier stage of the note's section 5
/// names the error.
#[test]
fn the_checks_run_in_the_order_of_the_note() {
    let unsupported = |schema, template, version| {
        Err(CodecError::UnsupportedSchema {
            schema,
            template,
            version,
        })
    };
    let good = sample(1);
    let set = |bytes: &[u8], changes: &[(usize, u8)]| {
        let mut bytes = bytes.to_vec();
        for (at, value) in changes {
            bytes[*at] = *value;
        }
        bytes
    };
    // The schema, the version and the template before the length.
    for (at, value, expected) in [
        (0, 6, unsupported(6, 1, 1)),
        (4, 0, unsupported(7, 1, 0)),
        (4, 2, unsupported(7, 1, 2)),
        (2, 0, unsupported(7, 0, 1)),
        (2, 15, unsupported(7, 15, 1)),
    ] {
        let bytes = set(&good, &[(at, value), (8, 0), (6, 0)]);
        assert_eq!(PeerMessage::decode(&bytes), expected);
    }
    // The message's length before the block's.
    let bytes = set(&good, &[(8, 45), (6, 31)]);
    assert_eq!(
        PeerMessage::decode(&bytes),
        Err(CodecError::MessageLength {
            declared: 45,
            actual: 44
        })
    );
    // The template's maximum too.
    let mut bytes = raw(1, &good[12..], &[0]);
    bytes[6] = 31;
    assert_eq!(
        PeerMessage::decode(&bytes),
        Err(CodecError::MessageLength {
            declared: 45,
            actual: 45
        })
    );
    // The block's length before a value.
    let bytes = with(&set(&good, &[(6, 31)]), 0, 8, 0);
    assert_eq!(PeerMessage::decode(&bytes), unsupported(7, 1, 1));
    // A template without a tail ends at its block: a longer message is
    // above its maximum.
    let long = raw(1, &good[12..], &[0]);
    assert!(matches!(
        PeerMessage::decode(&long),
        Err(CodecError::MessageLength { .. })
    ));
    // The count before the entries' bytes, of which there is none.
    assert_eq!(
        PeerMessage::decode(&with(&encoded_append(&HEAD, &[]), 42, 2, 65)),
        Err(CodecError::CountOverLimit {
            group: "entries",
            count: 65,
            max: 64
        })
    );
    // The count before a length, a length before a value.
    let append = with(&sample_append(), 60, 4, 65_582);
    assert!(matches!(
        PeerMessage::decode(&with(&append, 42, 2, 65)),
        Err(CodecError::CountOverLimit { .. })
    ));
    assert_eq!(
        PeerMessage::decode(&with(&append, 0, 8, 0)),
        Err(refused_value("payload_length"))
    );
    // An empty part before a value, and a command that is not all there.
    let part = raw(13, &with(&sample(13), 8, 8, 0)[12..68], b"");
    assert!(matches!(
        PeerMessage::decode(&part),
        Err(CodecError::LengthOutOfRange { field: "bytes", .. })
    ));
    let request = with(&sample(8), 0, 8, 0);
    assert!(matches!(
        PeerMessage::decode(&with(&request, 48, 2, 8)),
        Err(CodecError::Truncated { .. })
    ));
    // The tail's bounds before the lengths of the payloads.
    let mut after = vec![24, 0, 1, 0];
    after.resize(4 + 24 + MAX_TAIL + 1, 0xFF);
    assert!(matches!(
        PeerMessage::decode(&raw(5, &sample(5)[12..52], &after)),
        Err(CodecError::LengthOutOfRange {
            field: "payloads",
            ..
        })
    ));
    // The bytes after a command before a value.
    let mut request = request;
    request.push(0);
    request[8] += 1;
    assert!(matches!(
        PeerMessage::decode(&request),
        Err(CodecError::MessageLength { .. })
    ));
}

#[test]
fn every_truncation_of_every_sample_is_refused() {
    let append = sample_append();
    for message in samples(&append) {
        let whole = encoded(&message);
        for cut in 0..whole.len() {
            assert!(PeerMessage::decode(&whole[..cut]).is_err(), "{message:?}");
            let mut short = vec![0; cut];
            assert!(
                matches!(
                    message.encode(&mut short),
                    Err(CodecError::Truncated { .. })
                ),
                "{message:?} into {cut}"
            );
            // Cut, with a length that says so: only a tail may be shorter,
            // and then it is another message.
            if cut >= 12 {
                let mut cut = whole[..cut].to_vec();
                let length = (cut.len() as u32).to_le_bytes();
                cut[8..12].copy_from_slice(&length);
                if let Ok(other) = PeerMessage::decode(&cut) {
                    assert_ne!(other, message);
                    assert_eq!(encoded(&other), cut);
                    assert!(matches!(
                        message,
                        PeerMessage::RelayAnswer(_) | PeerMessage::SnapshotPart(_)
                    ));
                }
            }
        }
    }
}

#[test]
fn a_frame_carries_the_sender_and_one_message() {
    let append = sample_append();
    let mut out = vec![0; LARGEST_FRAME];
    for message in samples(&append) {
        let length = encode_frame(OWN, server(3), &message, &mut out).unwrap();
        let frame = &out[..length];
        assert_eq!(frame[..48], peer_frame::encode_header(OWN, 3));
        assert_eq!(frame[48..], encoded(&message));
        assert_eq!(decode_frame(OWN, server(3), frame), Ok(message));
    }
    let entries = [entry(9, b"payload")];
    let length = encode_append_frame(OWN, server(3), &HEAD, entries, &mut out).unwrap();
    assert_eq!(out[48..length], encoded_append(&HEAD, &entries));
    for capacity in 0..length {
        let mut short = vec![0; capacity];
        assert!(encode_append_frame(OWN, server(3), &HEAD, entries, &mut short).is_err());
    }
}

/// Each refusal of a frame, and that an earlier one hides the later ones.
#[test]
fn a_frame_is_refused_in_the_order_of_the_note() {
    let mut out = vec![0; 256];
    let message = PeerMessage::Vote(VOTE_SAMPLE);
    let length = encode_frame(OWN, server(1), &message, &mut out).unwrap();
    out.truncate(length);
    let seen = server(1);
    // From the last check to the first, each fault kept.
    out[60..68].fill(0);
    assert_eq!(
        decode_frame(OWN, seen, &out),
        Err(FrameError::Message(refused_value("term")))
    );
    for claimed in [0, 2, (1 << 32) | 1, MAX] {
        out[40..48].copy_from_slice(&claimed.to_le_bytes());
        assert_eq!(
            decode_frame(OWN, seen, &out),
            Err(FrameError::Sender { seen, claimed })
        );
    }
    out[8] = 0x08;
    let mut received = OWN;
    received.0[0] = 0x08;
    let foreign = decode_frame(OWN, seen, &out).unwrap_err();
    assert_eq!(
        foreign,
        FrameError::Identity {
            received,
            seen,
            claimed: MAX
        }
    );
    assert!(foreign.to_string().contains("from server 1"), "{foreign}");
    for at in [0, 4, 6] {
        let mut bad = out.clone();
        bad[at] ^= 0x40;
        assert_eq!(decode_frame(OWN, seen, &bad), Err(FrameError::Header));
    }
    out[0] = 0;
    assert_eq!(
        decode_frame(OWN, seen, &out[..47]),
        Err(FrameError::Length { length: 47 })
    );
    out.resize(LARGEST_FRAME + 1, 0);
    assert_eq!(
        decode_frame(OWN, seen, &out),
        Err(FrameError::Length {
            length: LARGEST_FRAME + 1
        })
    );
    // A header alone has no envelope.
    assert_eq!(
        decode_frame(OWN, seen, &peer_frame::encode_header(OWN, 1)),
        Err(FrameError::Message(CodecError::Truncated {
            needed: 12,
            available: 0
        }))
    );
    assert_eq!(ServerId::new(0), None);
    assert_eq!(server(u32::MAX).get(), u32::MAX);
}

/// The macro reads a tail before the block's fields, so neither its name
/// nor a reserved range may get in the way.
#[test]
fn a_tail_named_as_the_block_compiles_and_round_trips() {
    const TEMPLATE: Template = template(99, 9, 16);
    #[derive(Debug, PartialEq, Message)]
    #[message(template = TEMPLATE, zero = [(8, 1)])]
    struct Named<'a> {
        #[field(offset = 0)]
        term: u64,
        #[field(tail, min = 0, max = 16)]
        block: &'a [u8],
    }
    let message = Named {
        term: 5,
        block: b"tail",
    };
    let mut out = [0; 64];
    let length = message.encode(&mut out).unwrap();
    assert_eq!(
        out[..length],
        raw(99, &[5, 0, 0, 0, 0, 0, 0, 0, 0], b"tail")
    );
    let (block, decoder) = Decoder::new(&out[..length], &TEMPLATE).unwrap();
    assert_eq!(Named::decode(block, decoder), Ok(message));
    out[20] = 1;
    let (block, decoder) = Decoder::new(&out[..length], &TEMPLATE).unwrap();
    assert_eq!(
        Named::decode(block, decoder),
        Err(refused_value("reserved"))
    );
}

/// A term or an index, its ends more often than chance has them.
fn index() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), Just(1), Just(MAX - 1), 0..100u64, 0..MAX]
}

/// A term and an entry of the log that a message of that term may name.
fn position() -> impl Strategy<Value = (u64, u64, u64)> {
    (1..MAX, index(), any::<u64>()).prop_map(|(term, index, draw)| {
        let index_term = if index == 0 { 0 } else { 1 + draw % term };
        (term, index, index_term)
    })
}

fn any_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..200)
}

/// `message` with `bytes` in the field that borrows, if it has one. The
/// strategies leave that field empty.
fn filled<'a>(message: PeerMessage<'a>, bytes: &'a [u8]) -> PeerMessage<'a> {
    match message {
        PeerMessage::ForwardRequest(message) => PeerMessage::ForwardRequest(ForwardRequest {
            command: bytes,
            ..message
        }),
        PeerMessage::RelayAnswer(message) if message.code.has_reply() => {
            PeerMessage::RelayAnswer(RelayAnswer {
                reply: bytes,
                ..message
            })
        }
        PeerMessage::SnapshotPart(message) => {
            let bytes = if bytes.is_empty() { b"part" } else { bytes };
            let length = bytes.len() as u64;
            let total = message.total.max(length);
            PeerMessage::SnapshotPart(SnapshotPart {
                total,
                offset: message.offset.min(total - length),
                bytes,
                ..message
            })
        }
        other => other,
    }
}

/// An entry's term, event time and payload.
type OwnedEntry = (u64, u64, Vec<u8>);

fn borrowed(entries: &[OwnedEntry]) -> Vec<AppendEntry<'_>> {
    entries
        .iter()
        .map(|(term, event_time, payload)| AppendEntry {
            term: *term,
            event_time: *event_time,
            payload,
        })
        .collect()
}

fn any_append() -> impl Strategy<Value = (AppendHead, Vec<OwnedEntry>)> {
    (
        position(),
        index(),
        any::<u64>(),
        proptest::collection::vec((any::<u64>(), any::<u64>(), any_bytes()), 0..=64),
    )
        .prop_map(
            |((term, prev_index, prev_term), commit, epoch, mut entries)| {
                let head = AppendHead {
                    term,
                    prev_index: prev_index.min(MAX - 1 - entries.len() as u64),
                    prev_term,
                    commit,
                    epoch,
                };
                let least = prev_term.max(1);
                for entry in &mut entries {
                    entry.0 = least + entry.0 % (term - least + 1);
                }
                entries.sort_by_key(|entry| entry.0);
                (head, entries)
            },
        )
}

fn any_answer_code() -> impl Strategy<Value = AnswerCode> {
    prop_oneof![
        Just(AnswerCode::Applied),
        Just(AnswerCode::AppliedBefore),
        Just(AnswerCode::ReplyGone),
        Just(AnswerCode::ReplyTooLarge),
        Just(AnswerCode::SessionExpired),
        Just(AnswerCode::WindowFull),
        Just(AnswerCode::OtherCommand),
        any::<u64>().prop_map(|expected| AnswerCode::OutOfOrder { expected }),
        any::<(NonZeroU32, NonZeroU16)>().prop_map(|(active_service, active_schema)| {
            AnswerCode::VersionInactive {
                active_service,
                active_schema,
            }
        }),
        Just(AnswerCode::PastStop),
        Just(AnswerCode::Unknown),
    ]
}

fn any_not_proposed() -> impl Strategy<Value = NotProposed> {
    prop_oneof![
        any::<u32>().prop_map(|id| NotProposed::NotLeader {
            leader: ServerId::new(id)
        }),
        Just(NotProposed::NotLeader { leader: None }),
        Just(NotProposed::Backpressure),
        any::<(u32, NonZeroU32, NonZeroU16)>().prop_map(
            |(required_service, active_service, active_schema)| NotProposed::VersionInactive {
                required_service,
                active_service,
                active_schema,
            }
        ),
        Just(NotProposed::Stopping),
        Just(NotProposed::BoundsPending),
    ]
}

fn any_state() -> impl Strategy<Value = TransferState> {
    prop_oneof![
        any::<u64>().prop_map(|next_offset| TransferState::Receiving { next_offset }),
        any::<u64>().prop_map(|next_offset| TransferState::Complete { next_offset }),
        prop_oneof![
            Just(TransferRefusal::AboveLimit),
            Just(TransferRefusal::Mismatch),
            Just(TransferRefusal::NotNeeded),
            Just(TransferRefusal::Unreadable),
            Just(TransferRefusal::Storage),
            (1..=MAX).prop_map(|offset| TransferRefusal::NoTransfer { offset }),
            Just(TransferRefusal::TimedOut),
            Just(TransferRefusal::Busy),
        ]
        .prop_map(TransferState::Refused),
    ]
}

/// The consensus messages but the append.
fn any_consensus() -> impl Strategy<Value = PeerMessage<'static>> {
    prop_oneof![
        (position(), any::<u64>()).prop_map(|((term, last_index, last_term), round)| {
            PeerMessage::PreVote(PreVote {
                term,
                last_index,
                last_term,
                round,
            })
        }),
        (index(), any::<u64>(), any::<bool>()).prop_map(|(term, round, granted)| {
            PeerMessage::PreVoteReply(PreVoteReply {
                term,
                round,
                granted: granted && term != 0,
            })
        }),
        position().prop_map(|(term, last_index, last_term)| {
            PeerMessage::Vote(Vote {
                term,
                last_index,
                last_term,
            })
        }),
        (index(), any::<bool>())
            .prop_map(|(term, granted)| PeerMessage::VoteReply(VoteReply { term, granted })),
        (
            index(),
            any::<u64>(),
            index(),
            proptest::option::of(index())
        )
            .prop_map(|(term, epoch, index, hint)| {
                PeerMessage::AppendReply(AppendReply {
                    term,
                    epoch,
                    outcome: match hint {
                        None => AppendOutcome::Accepted { index },
                        Some(hint) => AppendOutcome::Rejected { probe: index, hint },
                    },
                })
            }),
    ]
}

/// The clients' messages and their answers.
fn any_client() -> impl Strategy<Value = PeerMessage<'static>> {
    let ids = || (1..=MAX, any::<[u8; 16]>().prop_map(Token), any::<u64>());
    prop_oneof![
        ids().prop_map(|(client, token, _)| {
            PeerMessage::ForwardRegister(ForwardRegister { client, token })
        }),
        (ids(), 1..=MAX, any::<u64>()).prop_map(|((client, token, sequence), epoch, lowest)| {
            PeerMessage::ForwardRequest(ForwardRequest {
                client,
                token,
                epoch,
                sequence,
                lowest_unanswered: lowest.min(sequence.saturating_add(1)),
                command: &[],
            })
        }),
        (
            ids(),
            1..=MAX,
            1..=MAX,
            1..=u32::MAX,
            1..=u32::MAX,
            1..=1_048_576u32
        )
            .prop_map(
                |((client, token, generation), epoch, ttl, sessions, window, response_bytes)| {
                    PeerMessage::RelayRegistered(RelayRegistered {
                        client,
                        token,
                        generation,
                        epoch,
                        ttl,
                        sessions,
                        window,
                        response_bytes,
                    })
                }
            ),
        (
            ids(),
            prop_oneof![
                Just(RegisterRefusal::SessionsFull),
                Just(RegisterRefusal::OutOfOrder),
                Just(RegisterRefusal::PastStop),
                Just(RegisterRefusal::Unknown),
            ]
        )
            .prop_map(|((client, token, generation), reason)| {
                PeerMessage::RelayRegisterRefused(RelayRegisterRefused {
                    client,
                    token,
                    generation,
                    reason,
                })
            }),
        (ids(), 1..=MAX, any::<u64>(), any_answer_code()).prop_map(
            |((client, token, generation), epoch, sequence, code)| {
                PeerMessage::RelayAnswer(RelayAnswer {
                    client,
                    token,
                    generation,
                    epoch,
                    sequence,
                    code,
                    reply: &[],
                })
            }
        ),
        (ids(), any_not_proposed()).prop_map(|((client, token, generation), reason)| {
            PeerMessage::RelayNotProposed(RelayNotProposed {
                client,
                token,
                generation,
                reason,
            })
        }),
    ]
}

/// The messages of a transfer.
fn any_transfer() -> impl Strategy<Value = PeerMessage<'static>> {
    prop_oneof![
        (
            1..=MAX,
            1..MAX,
            1..MAX,
            any::<u64>(),
            any::<(u64, u64)>(),
            any::<(u32, u32)>()
        )
            .prop_map(
                |(transfer, term, base_index, draw, (total, offset), (digest, part_crc))| {
                    PeerMessage::SnapshotPart(SnapshotPart {
                        transfer,
                        term,
                        base_index,
                        base_term: 1 + draw % term,
                        total,
                        offset,
                        digest,
                        part_crc,
                        bytes: &[],
                    })
                }
            ),
        (any::<u64>(), index(), index(), index(), any_state()).prop_map(
            |(transfer, term, base_index, base_term, state)| {
                PeerMessage::SnapshotStatus(SnapshotStatus {
                    transfer,
                    term,
                    base_index,
                    base_term,
                    state,
                })
            }
        ),
    ]
}

/// A message but the append, for [`filled`].
fn any_message() -> impl Strategy<Value = PeerMessage<'static>> {
    prop_oneof![any_consensus(), any_client(), any_transfer()]
}

/// The bytes of a legal message of any template.
fn any_encoded() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => (any_message(), any_bytes())
            .prop_map(|(message, bytes)| encoded(&filled(message, &bytes))),
        1 => any_append().prop_map(|(head, entries)| encoded_append(&head, &borrowed(&entries))),
    ]
}

/// Whatever `bytes` are, they are refused, or are the one encoding of what
/// they decode to.
fn refused_or_canonical(bytes: &[u8]) -> Result<bool, TestCaseError> {
    let Ok(message) = PeerMessage::decode(bytes) else {
        return Ok(false);
    };
    let mut out = vec![0; bytes.len()];
    prop_assert_eq!(message.encode(&mut out), Ok(bytes.len()));
    prop_assert_eq!(&out[..], bytes);
    Ok(true)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn a_legal_message_round_trips(
        message in any_message(),
        borrowed in any_bytes(),
    ) {
        let message = filled(message, &borrowed);
        let bytes = encoded(&message);
        prop_assert_eq!(PeerMessage::decode(&bytes), Ok(message));
        prop_assert!(refused_or_canonical(&bytes)?);
    }

    #[test]
    fn a_legal_append_round_trips((head, entries) in any_append()) {
        let entries = borrowed(&entries);
        let bytes = encoded_append(&head, &entries);
        let decoded = PeerMessage::decode(&bytes);
        let Ok(PeerMessage::Append(append)) = decoded else {
            return Err(TestCaseError::fail(format!("{decoded:?}")));
        };
        prop_assert_eq!(append.head, head);
        prop_assert_eq!(append.entries.iter().collect::<Vec<_>>(), entries);
        prop_assert!(refused_or_canonical(&bytes)?);
    }

    #[test]
    fn a_changed_message_is_refused_or_canonical(
        bytes in any_encoded(),
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in proptest::option::of(any::<prop::sample::Index>()),
        more in proptest::collection::vec(any::<u8>(), 0..4),
        fit in any::<bool>(),
    ) {
        let mut bytes = bytes;
        for (at, value) in changes {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len()));
        }
        bytes.extend(more);
        if fit && bytes.len() >= 12 {
            let length = (bytes.len() as u32).to_le_bytes();
            bytes[8..12].copy_from_slice(&length);
        }
        refused_or_canonical(&bytes)?;
    }

    #[test]
    fn hostile_bytes_after_a_good_envelope_are_refused_or_canonical(
        template in 0..16u16,
        body in proptest::collection::vec(prop_oneof![3 => Just(0u8), 1 => any::<u8>()], 0..300),
        count in 0..70u16,
    ) {
        let block = [32, 17, 24, 9, 40, 33, 24, 48, 60, 33, 63, 51, 56, 42]
            .get(usize::from(template).wrapping_sub(1))
            .copied()
            .unwrap_or(8)
            .min(body.len());
        let (block, after) = body.split_at(block);
        let mut after = after.to_vec();
        if template == 5 && after.len() >= 4 {
            after[..2].copy_from_slice(&24u16.to_le_bytes());
            after[2..4].copy_from_slice(&count.to_le_bytes());
        }
        refused_or_canonical(&raw(template, block, &after))?;
    }

    #[test]
    fn any_bytes_are_a_typed_refusal_or_a_frame(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        framed in any::<bool>(),
    ) {
        let mut frame = bytes;
        if framed {
            let header = peer_frame::encode_header(OWN, 1);
            frame.splice(..0, header);
        }
        if let Ok(message) = decode_frame(OWN, server(1), &frame) {
            let mut out = vec![0; frame.len()];
            prop_assert_eq!(
                encode_frame(OWN, server(1), &message, &mut out),
                Ok(frame.len())
            );
            prop_assert_eq!(out, frame);
        }
    }
}
