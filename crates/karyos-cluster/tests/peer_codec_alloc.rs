// SPDX-License-Identifier: Apache-2.0

//! The codec of the messages between peers allocates nothing, on success
//! and on error: a caller reserves memory only for a valid message
//! (ADR-0152 section 7).

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::peer_codec::{
    AnswerCode, AppendEntry, AppendHead, LARGEST_FRAME, MAX_ENTRIES, MAX_TAIL, PeerMessage,
    RelayAnswer, ServerId, SnapshotPart, Token, decode_frame, encode_append_frame, encode_frame,
};
use karyos_sys::alloc_count::{CountingAllocator, count};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const CLUSTER: ClusterId = ClusterId([0x11; 32]);

#[test]
fn encoding_and_decoding_allocate_nothing() {
    let server = ServerId::new(1).unwrap();
    let mut out = vec![0u8; LARGEST_FRAME];
    let payload = vec![0x5A_u8; MAX_TAIL / MAX_ENTRIES];
    let head = AppendHead {
        term: 3,
        prev_index: 10,
        prev_term: 2,
        commit: 9,
        epoch: 1,
    };
    let entries = [AppendEntry {
        term: 3,
        event_time: 7,
        payload: &payload,
    }; MAX_ENTRIES];

    let (length, seen) = count(|| encode_append_frame(CLUSTER, server, &head, entries, &mut out));
    assert_eq!((length, seen), (Ok(LARGEST_FRAME), 0));
    let (read, seen) = count(|| match decode_frame(CLUSTER, server, &out) {
        Ok(PeerMessage::Append(append)) => {
            append.entries.iter().map(|entry| entry.payload.len()).sum()
        }
        _ => 0,
    });
    assert_eq!((read, seen), (MAX_TAIL, 0));

    let part = vec![1u8; MAX_TAIL];
    for message in [
        PeerMessage::SnapshotPart(SnapshotPart {
            transfer: 1,
            term: 3,
            base_index: 10,
            base_term: 2,
            total: u64::MAX,
            offset: 0,
            digest: 0,
            part_crc: 0,
            bytes: &part,
        }),
        PeerMessage::RelayAnswer(RelayAnswer {
            client: 40,
            token: Token([0; 16]),
            generation: 0,
            epoch: 1,
            sequence: 1,
            code: AnswerCode::Applied,
            reply: &part,
        }),
    ] {
        let (length, seen) = count(|| encode_frame(CLUSTER, server, &message, &mut out));
        assert_eq!(seen, 0);
        let length = length.unwrap();
        let (same, seen) = count(|| decode_frame(CLUSTER, server, &out[..length]) == Ok(message));
        assert_eq!((same, seen), (true, 0));
    }
}

#[test]
fn a_refusal_allocates_nothing() {
    let server = ServerId::new(1).unwrap();
    let mut out = vec![0u8; 256];
    let head = AppendHead {
        term: 3,
        prev_index: 0,
        prev_term: 0,
        commit: 0,
        epoch: 1,
    };
    let entry = AppendEntry {
        term: 3,
        event_time: 7,
        payload: b"payload",
    };
    let length = encode_append_frame(CLUSTER, server, &head, [entry], &mut out).unwrap();
    // One byte of every part of the frame in turn. The count and the
    // lengths say more than there is, up to the end of their range.
    for at in 0..length {
        let kept = out[at];
        out[at] = 0xFF;
        let (_, seen) = count(|| decode_frame(CLUSTER, server, &out[..length]).is_err());
        assert_eq!(seen, 0, "byte {at}");
        out[at] = kept;
    }
    let (refused, seen) = count(|| {
        encode_append_frame(CLUSTER, server, &head, [entry; MAX_ENTRIES + 1], &mut out).is_err()
            && encode_append_frame(CLUSTER, server, &head, [entry], &mut out[..100]).is_err()
    });
    assert_eq!((refused, seen), (true, 0));
}
