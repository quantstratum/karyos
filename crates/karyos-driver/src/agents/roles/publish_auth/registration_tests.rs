// SPDX-License-Identifier: Apache-2.0

//! A dynamic publication's registrant endpoint, unit level (ADR-0130
//! decision 3; #1335 review M1): a registrant acts, and takes its slot,
//! only at the endpoint its verified establishment was first answered at.
//! The roles read it through [`PublicationAuth::bound_at`] both when a
//! verified control arrives and when the first SM takes a slot.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use karyos_protocol::network::{
    Alias, ChallengeBlock, Control, Identity, Receiver, RspChallenge, RspRegister,
};

use super::{Opened, PublicationAuth, RegisterReason};
use crate::agents::EndpointId;
use crate::wire_auth::{Proof, ProofKind};
use crate::wire_keys::KeyFile;

const ALIAS: Alias = Alias {
    session_id: 5,
    stream_id: 6,
};

const IDENTITY: Identity = Identity {
    driver_id: [1, 2],
    registration_id: 3,
    incarnation: 1,
};

const RECEIVER: u64 = 66;

fn key(name: &str, text: &str) -> KeyFile {
    crate::wire_keys::parse(name, text.as_bytes()).unwrap()
}

fn channel() -> KeyFile {
    key(
        "3-1.key",
        "format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n",
    )
}

fn pairwise() -> KeyFile {
    key(
        "9-1.key",
        "format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
}

fn endpoint(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// A dynamic publication whose roster is the one pairwise key.
fn dynamic() -> PublicationAuth {
    let pairwise = pairwise();
    let mut auth = PublicationAuth::new(
        EndpointId(1),
        ALIAS,
        IDENTITY,
        1,
        &channel(),
        &[&[&pairwise]],
    )
    .unwrap();
    auth.set_clock(|| 1_795_000_000_000_000_000);
    auth.enable_registration(&[&[&pairwise]]).unwrap();
    auth
}

/// The registrant's CHALLENGE of boot id `boot`, sealed in domain 6.
fn challenge(boot: u64) -> Vec<u8> {
    let file = pairwise();
    let proof = Proof::new(
        ProofKind::RspSetup {
            receiver_id: RECEIVER,
        },
        ALIAS,
        Some(&file),
        [&file],
        1,
    )
    .unwrap();
    let mut out = [0_u8; 256];
    let frames = Control::Challenge(RspChallenge {
        alias: ALIAS,
        identity: IDENTITY,
        challenge: ChallengeBlock {
            receiver_boot_id: [boot, boot],
            nonce: [7, 7],
        },
    })
    .encode(&mut out)
    .unwrap();
    let length = proof.seal(&mut out, frames).unwrap();
    out[..length].to_vec()
}

/// Opens `datagram` and records its answer at `at`, as the sender role
/// does once the ANSWER goes; returns whether it bound.
fn answer(auth: &mut PublicationAuth, datagram: &[u8], at: SocketAddr) -> bool {
    let Ok(Opened::RspSetup(_, establishing)) = auth.open(datagram, IDENTITY, 1) else {
        panic!("a verified CHALLENGE");
    };
    auth.answered_at(establishing.receiver_id, at, establishing.bind);
    establishing.bind
}

/// The binding commits when its CHALLENGE verifies, before any ANSWER: a
/// copy answered again at a second endpoint, after or before the first
/// answer, moves nothing. Only that first endpoint is the registrant's;
/// a new binding (a new boot id) answered elsewhere moves it.
#[test]
fn a_registrant_is_bound_only_at_its_first_answered_endpoint() {
    let (first, second) = (endpoint(4001), endpoint(4002));
    let mut auth = dynamic();
    assert!(!auth.bound_at(RECEIVER, first), "nothing bound yet");
    let boot = challenge(1);
    assert!(answer(&mut auth, &boot, first));
    // The same CHALLENGE answered again at another endpoint.
    assert!(!answer(&mut auth, &boot, second));
    assert!(auth.bound_at(RECEIVER, first));
    assert!(!auth.bound_at(RECEIVER, second));
    assert!(!auth.bound_at(RECEIVER + 1, first), "another receiver");
    // A restart: a new binding, answered at the second endpoint.
    assert!(answer(&mut auth, &challenge(2), second));
    assert!(auth.bound_at(RECEIVER, second));
    assert!(!auth.bound_at(RECEIVER, first));
}

/// A copy verified first and refused before any answer (its endpoint has
/// no pending entry) records nothing: the first endpoint actually
/// answered is the registrant's.
#[test]
fn a_binding_verified_before_any_answer_takes_the_first_answered_endpoint() {
    let (real, copy) = (endpoint(4001), endpoint(4002));
    let mut auth = dynamic();
    let boot = challenge(1);
    // The copy verifies and binds, and is then refused unanswered.
    let Ok(Opened::RspSetup(_, establishing)) = auth.open(&boot, IDENTITY, 1) else {
        panic!("a verified CHALLENGE");
    };
    assert!(establishing.bind);
    assert!(!auth.bound_at(RECEIVER, copy));
    // The original is then answered at its own endpoint.
    assert!(!answer(&mut auth, &boot, real));
    assert!(auth.bound_at(RECEIVER, real));
    assert!(!auth.bound_at(RECEIVER, copy));
}

/// Receiver 66's REGISTER of boot `boot` with sequence `seq`, sealed in
/// domain 7 under its pairwise key.
fn register(boot: u64, seq: u64) -> Vec<u8> {
    let file = pairwise();
    let proof = Proof::new(
        ProofKind::Register {
            receiver_id: RECEIVER,
        },
        Alias {
            session_id: 0,
            stream_id: ALIAS.stream_id,
        },
        Some(&file),
        [&file],
        1,
    )
    .unwrap();
    let mut out = [0_u8; 256];
    let frames = Control::Register(RspRegister {
        stream_id: ALIAS.stream_id,
        receiver: Receiver {
            receiver_boot_id: [boot, boot],
            receiver_id: RECEIVER,
        },
    })
    .encode(&mut out)
    .unwrap();
    let length = proof.seal_at(&mut out, frames, seq).unwrap();
    out[..length].to_vec()
}

/// Opens and accepts `datagram`, as the sender role does for a REGISTER
/// that took a pending entry.
fn accept(auth: &mut PublicationAuth, datagram: &[u8]) {
    let verified = auth.open_register(datagram).unwrap();
    auth.accept_register(&verified).unwrap();
}

/// #1338 review M1 (ADR-0130 decision 4): a VM generation change unbinds
/// every receiver but keeps the retired boot ids with the freshness
/// slots. A captured REGISTER of a boot its receiver's restart retired is
/// still a replay afterwards, so it cannot retire the live boot and lock
/// the receiver out; the live boot keeps registering.
#[test]
fn a_generation_change_keeps_a_retired_boot_retired() {
    let mut auth = dynamic();
    let first = register(1, 0);
    accept(&mut auth, &first);
    // The receiver restarts as boot 2: boot 1 is retired.
    accept(&mut auth, &register(2, 0));
    auth.unbind_all();
    assert_eq!(
        auth.open_register(&first).map(drop),
        Err(RegisterReason::Replay)
    );
    accept(&mut auth, &register(2, 1));
}
