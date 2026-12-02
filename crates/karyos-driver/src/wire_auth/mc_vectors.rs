// SPDX-License-Identifier: Apache-2.0

//! Gate H5 for authenticated multicast (ADR-0129): the implementation
//! reproduces, byte for byte, the vectors of a second and independent
//! implementation, `tests/vectors/auth_mc_v1.py` (Python standard library,
//! written from the documents only): SETUP variant 4 AUTH MC ANSWER, the
//! domain 1 and 5 keys of a `group` file, the ANSWER sealed under the
//! group SETUP proof key, and a heartbeat at the floor sealed under the
//! group DATA key. Every single-bit change of each envelope is refused
//! (H1).
//!
//! The frames are built with the production codecs and the keys from the
//! `group` key file through [`Sealer`], [`Proof`] and [`Context::derive`];
//! nothing is read from the vectors to build what is compared against
//! them.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::HashMap;

use karyos_protocol::frame::{Flags, FrameHeader, FrameType, Word0};
use karyos_protocol::network::auth_multicast::{AuthMcAnswer, MAX_AUTH_MC_ANSWER_LENGTH};
use karyos_protocol::network::{ChallengeBlock, Lanes, SetupAnswer, TermParams};

use super::*;
use crate::wire_keys::parse;

const VECTORS: &str = include_str!("../../tests/vectors/auth-mc-v1.txt");

/// The `group` file of the generator: key 21, epoch 2, publisher 5.
const GROUP: &str = "format=karyos-wire-key-v1\nkey_id=21\nfile_epoch=2\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\nchannel_id=7\nstream_id=1001\npublisher_id=5\n";
/// A `channel` file with the same secret: never a multicast sender's key.
const CHANNEL: &str = "format=karyos-wire-key-v1\nkey_id=21\nfile_epoch=2\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\nchannel_id=7\nstream_id=1001\n";

/// network-control-schemas.md section 5.1.
const ALIAS: Alias = Alias {
    session_id: 0x1234_5678,
    stream_id: 1001,
};
const IDENTITY: Identity = Identity {
    driver_id: [0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210],
    registration_id: 7,
    incarnation: 1,
};
const TERM: TermParams = TermParams {
    term_length: 65536,
    initial_term_id: -2,
    mtu: 1408,
};
const PARTY_EPOCH: u8 = 1;
const SEQ_FLOOR: u64 = 4660;
const PARTY: Party = Party::GroupSender {
    identity: IDENTITY,
    lane_count: 2,
};
const NOW: u64 = 1_796_083_200_000_000_000;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn vectors() -> HashMap<(String, String), String> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let name = parts.next().unwrap().to_owned();
            let field = parts.next().unwrap().to_owned();
            ((name, field), parts.next().unwrap_or("").to_owned())
        })
        .collect()
}

fn get(all: &HashMap<(String, String), String>, name: &str, field: &str) -> Vec<u8> {
    hex(all
        .get(&(name.to_owned(), field.to_owned()))
        .unwrap_or_else(|| panic!("no vector {name} {field}")))
}

fn answer() -> AuthMcAnswer {
    AuthMcAnswer {
        answer: SetupAnswer {
            alias: ALIAS,
            identity: IDENTITY,
            term: TERM,
            challenge: ChallengeBlock {
                receiver_boot_id: [0xA1A2_A3A4_A5A6_A7A8, 0xB1B2_B3B4_B5B6_B7B8],
                nonce: [0xC1C2_C3C4_C5C6_C7C8, 0xD1D2_D3D4_D5D6_D7D8],
            },
            joins: Lanes::new(&[4096, 0]).unwrap(),
        },
        file_epoch: 2,
        party_epoch: PARTY_EPOCH,
        seq_floor: SEQ_FLOOR,
    }
}

fn heartbeat() -> Vec<u8> {
    let mut out = [0_u8; 32];
    FrameHeader {
        word0: Word0::new(32, Flags::NONE, FrameType::Data),
        term_offset: 4096,
        session_id: ALIAS.session_id,
        stream_id: ALIAS.stream_id,
        term_id: TERM.initial_term_id,
        reserved_value: 0,
    }
    .encode(&mut out)
    .unwrap();
    out.to_vec()
}

fn sealed(seal: impl FnOnce(&mut [u8], usize) -> usize, frames: &[u8]) -> Vec<u8> {
    let mut buf = vec![0_u8; frames.len() + ENVELOPE_LEN];
    buf[..frames.len()].copy_from_slice(frames);
    let len = seal(&mut buf, frames.len());
    buf.truncate(len);
    buf
}

fn every_change_is_refused(name: &str, datagram: &[u8], refuses: impl Fn(&[u8]) -> bool) {
    for bit in 0..datagram.len() * 8 {
        let mut changed = datagram.to_vec();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(refuses(&changed), "{name}: bit {bit} accepted");
    }
    assert!(
        refuses(&datagram[..datagram.len() - 1]),
        "{name}: truncation"
    );
    let mut longer = datagram.to_vec();
    longer.push(0);
    assert!(refuses(&longer), "{name}: extension");
}

#[test]
fn the_production_codec_encodes_the_independent_auth_mc_answer() {
    let all = vectors();
    let mut out = [0_u8; MAX_AUTH_MC_ANSWER_LENGTH];
    let len = answer().encode(&mut out).unwrap();
    assert_eq!(out[..len].to_vec(), get(&all, "frames", "auth-mc-answer"));
    assert_eq!(AuthMcAnswer::decode(&out[..len]), Ok(answer()));
    assert_eq!(heartbeat(), get(&all, "frames", "heartbeat"));
    assert_eq!(
        all[&("answer".into(), "seq_floor".into())],
        SEQ_FLOOR.to_string()
    );
    assert_eq!(all[&("answer".into(), "file_epoch".into())], "2");
    assert_eq!(
        all[&("answer".into(), "party_epoch".into())],
        PARTY_EPOCH.to_string()
    );
}

#[test]
fn the_group_key_contexts_match_the_independent_vectors() {
    let all = vectors();
    let group = parse("21-2.key", GROUP.as_bytes()).unwrap();
    let Material::Secret(secret) = &group.material else {
        panic!("a group file has a secret")
    };
    let data = PARTY.context(group.file_epoch, PARTY_EPOCH, group.key_id);
    assert_eq!(
        data.info_bytes().0[..data.info_bytes().1].to_vec(),
        get(&all, "kdf-group-data", "info")
    );
    assert_eq!(
        data.derive(secret).to_vec(),
        get(&all, "kdf-group-data", "okm")
    );
    let setup = Context::Setup {
        file_epoch: group.file_epoch,
        key_id: group.key_id,
        profile_id: PROFILE_ID,
    };
    assert_eq!(
        setup.info_bytes().0[..setup.info_bytes().1].to_vec(),
        get(&all, "kdf-group-setup", "info")
    );
    assert_eq!(
        setup.derive(secret).to_vec(),
        get(&all, "kdf-group-setup", "okm")
    );
}

#[test]
fn the_group_envelopes_match_the_independent_vectors_and_refuse_every_change() {
    let all = vectors();
    let group = parse("21-2.key", GROUP.as_bytes()).unwrap();

    // The ANSWER, the publication's second SETUP proof (the ANNOUNCE is
    // its first, at sequence 0).
    let setup = Proof::new(ProofKind::GroupSetup, ALIAS, Some(&group), [&group], 2).unwrap();
    let check = Proof::new(ProofKind::GroupSetup, ALIAS, None, [&group], 2).unwrap();
    let _announce = sealed(|buf, n| setup.seal(buf, n).unwrap(), &[0_u8; 72]);
    let mut frames = [0_u8; MAX_AUTH_MC_ANSWER_LENGTH];
    let len = answer().encode(&mut frames).unwrap();
    let datagram = sealed(|buf, n| setup.seal(buf, n).unwrap(), &frames[..len]);
    assert_eq!(datagram, get(&all, "env-auth-mc-answer", "datagram"));
    assert!(check.verify(&datagram).is_ok());
    every_change_is_refused("auth-mc-answer", &datagram, |d| check.verify(d).is_err());

    // The first heartbeat at the floor under the group DATA key.
    let mut sealer = Sealer::new(&group, PARTY, ALIAS).unwrap();
    sealer.jump_to(PARTY_EPOCH, SEQ_FLOOR);
    let datagram = sealed(|buf, n| sealer.seal(buf, n).unwrap(), &heartbeat());
    assert_eq!(datagram, get(&all, "env-heartbeat-at-floor", "datagram"));
    let verifier = Verifier::new([&group], PARTY, ALIAS).unwrap();
    assert!(verifier.check(&datagram, NOW).is_ok());
    every_change_is_refused("heartbeat-at-floor", &datagram, |d| {
        verifier.check(d, NOW).is_err()
    });
}

/// The usage limit (manifest 4.3, ADR-0086 section 7): a multicast sender
/// whose next sequence under party epoch 1 is the 75% point seals its next
/// datagram under party epoch 2 from sequence 0, with that epoch's key, as
/// the independent generator models it. A receiver's floor for epoch 1
/// does not apply to the later epoch pair (ADR-0129 decision 4).
#[test]
fn a_rollover_past_the_usage_threshold_matches_the_independent_vectors() {
    let all = vectors();
    assert_eq!(
        all[&("rollover".into(), "rotate_at".into())],
        ROTATE_AT.to_string()
    );
    let group = parse("21-2.key", GROUP.as_bytes()).unwrap();
    let Material::Secret(secret) = &group.material else {
        panic!("a group file has a secret")
    };
    let next = PARTY.context(group.file_epoch, PARTY_EPOCH + 1, group.key_id);
    assert_eq!(
        next.info_bytes().0[..next.info_bytes().1].to_vec(),
        get(&all, "kdf-group-data-next", "info")
    );
    assert_eq!(
        next.derive(secret).to_vec(),
        get(&all, "kdf-group-data-next", "okm")
    );

    let mut sealer = Sealer::new(&group, PARTY, ALIAS).unwrap();
    sealer.jump_to(PARTY_EPOCH, ROTATE_AT);
    let datagram = sealed(|buf, n| sealer.seal(buf, n).unwrap(), &heartbeat());
    assert_eq!(sealer.party_epoch(), PARTY_EPOCH + 1);
    assert_eq!(datagram, get(&all, "env-heartbeat-rollover", "datagram"));
    // A fresh receiver is at party epoch 0 and takes only the next one: an
    // epoch two ahead is refused. Once it has committed epoch 1 traffic
    // (the heartbeat at the floor), epoch 2 is its next, and verifies.
    let mut verifier = Verifier::new([&group], PARTY, ALIAS).unwrap();
    assert!(verifier.check(&datagram, NOW).is_err());
    let mut at_floor = Sealer::new(&group, PARTY, ALIAS).unwrap();
    at_floor.jump_to(PARTY_EPOCH, SEQ_FLOOR);
    let first = sealed(|buf, n| at_floor.seal(buf, n).unwrap(), &heartbeat());
    let checked = verifier.check(&first, NOW).unwrap();
    verifier.commit(checked, NOW).unwrap();
    assert!(verifier.check(&datagram, NOW).is_ok());
    every_change_is_refused("heartbeat-rollover", &datagram, |d| {
        verifier.check(d, NOW).is_err()
    });
}

/// ADR-0129 decision 2: a multicast sender's keys come from a `group` file
/// only, and the unicast ones never do.
#[test]
fn a_group_file_keys_only_the_multicast_parties() {
    let group = parse("21-2.key", GROUP.as_bytes()).unwrap();
    let channel = parse("21-2.key", CHANNEL.as_bytes()).unwrap();
    assert!(Sealer::new(&channel, PARTY, ALIAS).is_err());
    assert!(Proof::new(ProofKind::GroupSetup, ALIAS, Some(&channel), [&channel], 2).is_err());
    let unicast = Party::Sender {
        identity: IDENTITY,
        lane_count: 2,
        receiver_boot_id: [1, 2],
        nonce: [3, 4],
    };
    assert!(Sealer::new(&group, unicast, ALIAS).is_err());
    assert!(Proof::new(ProofKind::Setup, ALIAS, Some(&group), [&group], 2).is_err());
}

/// ADR-0129 decision 4: after an ANSWER with floor `(2, 1, 4660)` under key
/// 21, a domain 1 datagram goes on to its MAC only under key 21 and at or
/// above the floor of that pair, or under a later pair; anything else is
/// dropped before the MAC.
#[test]
fn the_floor_admits_only_the_answers_pair_at_or_above_it_or_a_later_pair() {
    let floor = SeqFloor {
        key_id: 21,
        file_epoch: 2,
        party_epoch: 1,
        seq_floor: SEQ_FLOOR,
    };
    assert_eq!(floor.admits(21, 2, 1, SEQ_FLOOR), Ok(()));
    assert_eq!(floor.admits(21, 2, 1, u64::MAX), Ok(()));
    // A later party epoch, a later file epoch: any sequence.
    assert_eq!(floor.admits(21, 2, 2, 0), Ok(()));
    assert_eq!(floor.admits(21, 3, 0, 0), Ok(()));
    // Below the floor, an earlier party epoch, an earlier file epoch.
    assert_eq!(
        floor.admits(21, 2, 1, SEQ_FLOOR - 1),
        Err(FloorDrop::BeforeFloor)
    );
    assert_eq!(floor.admits(21, 2, 1, 0), Err(FloorDrop::BeforeFloor));
    assert_eq!(
        floor.admits(21, 2, 0, u64::MAX),
        Err(FloorDrop::BeforeFloor)
    );
    assert_eq!(
        floor.admits(21, 1, 9, u64::MAX),
        Err(FloorDrop::BeforeFloor)
    );
    // Another sender's key, whatever it carries.
    assert_eq!(
        floor.admits(22, 2, 1, SEQ_FLOOR),
        Err(FloorDrop::WrongSender)
    );
    assert_eq!(floor.admits(22, 3, 0, 0), Err(FloorDrop::WrongSender));
}
