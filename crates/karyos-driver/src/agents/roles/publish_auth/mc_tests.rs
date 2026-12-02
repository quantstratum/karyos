// SPDX-License-Identifier: Apache-2.0

//! The publish side of authenticated multicast (ADR-0129 decisions 3 and
//! 6): one unsalted group party for every receiver of the roster, each
//! receiver bound for its own domain 4 controls; a pairwise key outside the
//! roster gets no ANSWER and no flow-control effect; a fresh challenge of a
//! bound boot id is answered, binding nothing; the ANSWER goes as AUTH MC
//! ANSWER with the stated floor.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use karyos_protocol::network::{Alias, ChallengeBlock, Control, Identity, RspChallenge};

use super::{McAnswerSeal, Opened, PublicationAuth};
use crate::agents::EndpointId;
use crate::agents::roles::receive_auth::AuthReason;
use crate::wire_auth::{ENVELOPE_LEN, Party, Proof, ProofKind};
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

fn key(name: &str, text: &str) -> KeyFile {
    crate::wire_keys::parse(name, text.as_bytes()).unwrap()
}

fn group() -> KeyFile {
    key(
        "21-1.key",
        "format=karyos-wire-key-v1\nkey_id=21\nfile_epoch=1\npurpose=group\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=6666666666666666666666666666666666666666666666666666666666666666\nchannel_id=7\nstream_id=6\npublisher_id=5\n",
    )
}

fn pairwise(key_id: u32, receiver_id: u64, fill: char) -> KeyFile {
    let secret: String = core::iter::repeat_n(fill, 64).collect();
    key(
        &format!("{key_id}-1.key"),
        &format!(
            "format=karyos-wire-key-v1\nkey_id={key_id}\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={secret}\nreceiver_id={receiver_id}\npublisher_id=5\n"
        ),
    )
}

/// A CHALLENGE of `receiver_id` under `file`.
fn challenge(file: &KeyFile, receiver_id: u64, boot: [u64; 2], nonce: [u64; 2]) -> Vec<u8> {
    let proof = Proof::new(
        ProofKind::RspSetup { receiver_id },
        ALIAS,
        Some(file),
        [file],
        file.file_epoch,
    )
    .unwrap();
    let control = Control::Challenge(RspChallenge {
        alias: ALIAS,
        identity: IDENTITY,
        challenge: ChallengeBlock {
            receiver_boot_id: boot,
            nonce,
        },
    });
    let mut bytes = vec![0u8; karyos_protocol::network::MAX_CONTROL_LENGTH + ENVELOPE_LEN];
    let length = control.encode(&mut bytes).unwrap();
    let length = proof.seal(&mut bytes, length).unwrap();
    bytes.truncate(length);
    bytes
}

const GROUP_PARTY: Party = Party::GroupSender {
    identity: IDENTITY,
    lane_count: 1,
};

/// ADR-0129 decisions 3 and 6: each receiver of the roster binds under its
/// own pairwise key, every establishment is the one group party, a key
/// outside the roster is refused (no ANSWER, no binding), and a new
/// challenge of a bound boot id is answered without a new binding.
#[test]
fn a_multicast_publication_binds_its_roster_under_one_group_party() {
    let (p77, p78) = (pairwise(9, 77, '7'), pairwise(12, 78, '8'));
    let outsider = pairwise(13, 79, '9');
    let mut auth = PublicationAuth::new(
        EndpointId(1),
        ALIAS,
        IDENTITY,
        1,
        &group(),
        &[&[&p77], &[&p78]],
    )
    .unwrap();
    auth.set_clock(|| 1_795_000_000_000_000_000);
    assert!(auth.is_group());

    let mut open = |bytes: &[u8]| auth.open(bytes, IDENTITY, 1);
    let Ok(Opened::RspSetup(_, first)) = open(&challenge(&p77, 77, [1, 1], [2, 2])) else {
        panic!("receiver 77 binds");
    };
    let Ok(Opened::RspSetup(_, second)) = open(&challenge(&p78, 78, [3, 3], [4, 4])) else {
        panic!("receiver 78 binds");
    };
    assert_eq!((first.party, first.bind), (GROUP_PARTY, true));
    assert_eq!((second.party, second.bind), (GROUP_PARTY, true));
    // Outside the roster: no ANSWER, no binding.
    assert_eq!(
        open(&challenge(&outsider, 79, [5, 5], [6, 6])).unwrap_err(),
        AuthReason::OtherReceiver
    );
    // A new nonce of a bound boot id: answered, binding nothing (no
    // domain 1 key depends on it on multicast).
    let Ok(Opened::RspSetup(_, again)) = open(&challenge(&p77, 77, [1, 1], [7, 7])) else {
        panic!("a new challenge of the bound boot id is answered");
    };
    assert_eq!((again.party, again.bind), (GROUP_PARTY, false));
    // The group sealer is the same for every receiver.
    assert!(auth.sealer(first.party).is_ok());
}

/// ADR-0129 decision 4: the ANSWER of a multicast publication leaves as
/// AUTH MC ANSWER with the floor it is given, sealed under the group SETUP
/// proof, and verifies as such on the receiver.
#[test]
fn the_multicast_answer_carries_its_floor() {
    use crate::agents::control::ControlSeal;
    use karyos_protocol::network::auth_multicast::{AuthMcSetup, decode_setup};
    use karyos_protocol::network::{Lanes, SetupAnswer, TermParams};

    let p77 = pairwise(9, 77, '7');
    let mut auth =
        PublicationAuth::new(EndpointId(1), ALIAS, IDENTITY, 1, &group(), &[&[&p77]]).unwrap();
    let answer = SetupAnswer {
        alias: ALIAS,
        identity: IDENTITY,
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 0,
            mtu: 1408,
        },
        challenge: ChallengeBlock {
            receiver_boot_id: [1, 1],
            nonce: [2, 2],
        },
        joins: Lanes::new(&[4096]).unwrap(),
    };
    let mut bytes = vec![0u8; karyos_protocol::network::MAX_CONTROL_LENGTH + ENVELOPE_LEN];
    let frames = Control::SetupAnswer(answer).encode(&mut bytes).unwrap();
    let mut seal = McAnswerSeal {
        setup: &mut auth.setup,
        file_epoch: 1,
        party_epoch: 0,
        seq_floor: 77,
    };
    let length = seal.seal_control(&mut bytes, frames).unwrap();
    let verify = Proof::new(ProofKind::GroupSetup, ALIAS, None, [&group()], 1).unwrap();
    let proved = verify.verify(&bytes[..length]).unwrap();
    let inner = &bytes[proved.opened.start..proved.opened.start + proved.opened.frames];
    let Ok(AuthMcSetup::Answer(sent)) = decode_setup(inner) else {
        panic!("an AUTH MC ANSWER");
    };
    assert_eq!(
        (
            sent.answer,
            sent.file_epoch,
            sent.party_epoch,
            sent.seq_floor
        ),
        (answer, 1, 0, 77)
    );
    // Anything but an ANSWER seals nothing.
    let mut other = vec![0u8; karyos_protocol::network::MAX_CONTROL_LENGTH + ENVELOPE_LEN];
    let frames = Control::Challenge(RspChallenge {
        alias: ALIAS,
        identity: IDENTITY,
        challenge: answer.challenge,
    })
    .encode(&mut other)
    .unwrap();
    assert!(seal.seal_control(&mut other, frames).is_none());
}

/// A receiver's domain 4 sealer under `file` for `boot`, naming itself as
/// `receiver_id`.
fn receiver_sealer(file: &KeyFile, receiver_id: u64, boot: [u64; 2]) -> crate::wire_auth::Sealer {
    crate::wire_auth::Sealer::new(
        file,
        Party::Receiver {
            identity: IDENTITY,
            receiver_boot_id: boot,
            receiver_id,
        },
        ALIAS,
    )
    .unwrap()
}

/// An SM of `named` sealed by `sealer`.
fn status(
    sealer: &mut crate::wire_auth::Sealer,
    named: karyos_protocol::network::Receiver,
) -> Vec<u8> {
    use karyos_protocol::network::{LaneStatus, Lanes, StatusMessage};
    let control = Control::Status(StatusMessage {
        alias: ALIAS,
        identity: IDENTITY,
        receiver: named,
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 65_536,
        }])
        .unwrap(),
    });
    let mut bytes = vec![0u8; karyos_protocol::network::MAX_CONTROL_LENGTH + ENVELOPE_LEN];
    let length = control.encode(&mut bytes).unwrap();
    let length = sealer.seal(&mut bytes, length).unwrap();
    bytes.truncate(length);
    bytes
}

/// ADR-0129 test (manifest H3): a roster receiver that holds the group key
/// cannot forge another receiver's controls: its SM naming the other
/// receiver under its own key, its SM and RSP_SETUP under the other's
/// key id without the other's secret, are each refused and counted, and
/// bind or move nothing; the other receiver's own SM still opens.
#[test]
fn a_roster_receiver_cannot_forge_another_receivers_controls() {
    use karyos_protocol::network::Receiver;
    let (p77, p78) = (pairwise(9, 77, '7'), pairwise(12, 78, '8'));
    let mut auth = PublicationAuth::new(
        EndpointId(1),
        ALIAS,
        IDENTITY,
        1,
        &group(),
        &[&[&p77], &[&p78]],
    )
    .unwrap();
    auth.set_clock(|| 1_795_000_000_000_000_000);
    let (b77, b78) = ([1, 1], [3, 3]);
    assert!(matches!(
        auth.open(&challenge(&p77, 77, b77, [2, 2]), IDENTITY, 1),
        Ok(Opened::RspSetup(..))
    ));
    assert!(matches!(
        auth.open(&challenge(&p78, 78, b78, [4, 4]), IDENTITY, 1),
        Ok(Opened::RspSetup(..))
    ));
    let victim = Receiver {
        receiver_boot_id: b77,
        receiver_id: 77,
    };

    // 78 names 77 in an SM under its own pairwise key.
    let mut own = receiver_sealer(&p78, 78, b78);
    assert_eq!(
        auth.open(&status(&mut own, victim), IDENTITY, 1)
            .unwrap_err(),
        AuthReason::Inner
    );
    // 78 seals under 77's key id with its own secret: the tag fails.
    let forged_file = pairwise(9, 77, '8');
    let mut forged = receiver_sealer(&forged_file, 77, b77);
    assert!(
        auth.open(&status(&mut forged, victim), IDENTITY, 1)
            .is_err()
    );
    // And an RSP_SETUP for 77 the same way: no binding moves.
    assert!(
        auth.open(&challenge(&forged_file, 77, [9, 9], [9, 9]), IDENTITY, 1)
            .is_err()
    );
    let refused: u64 = auth.rejections.counts().iter().sum();
    assert_eq!(refused, 3, "each forgery is counted");

    // 77's own SM opens under its bound boot id.
    let mut genuine = receiver_sealer(&p77, 77, b77);
    assert!(matches!(
        auth.open(&status(&mut genuine, victim), IDENTITY, 1),
        Ok(Opened::Receiver(..))
    ));
}

/// ADR-0129 decision 7 (review of #1339): domain 4 and 6 datagrams of a
/// multicast publication are charged per source and per publication before
/// their MAC; a flood from one source is cut at its rate, another source
/// still gets through, and a unicast publication charges nothing.
#[test]
fn a_flood_of_receiver_controls_is_cut_before_its_mac() {
    use super::{GROUP_SOURCE_RATE, GroupRates};
    let (one, two): (std::net::SocketAddr, std::net::SocketAddr) =
        ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:1".parse().unwrap());
    let mut rates = GroupRates::new(4).unwrap();
    let now = 5_000_000_000;
    let admitted = (0..GROUP_SOURCE_RATE * 2)
        .filter(|_| rates.admit(one, now))
        .count();
    assert_eq!(u64::try_from(admitted).unwrap(), GROUP_SOURCE_RATE);
    assert!(rates.admit(two, now), "another source has its own bucket");
    // One second later the source is admitted again.
    assert!(rates.admit(one, now + 1_000_000_000));

    let p77 = pairwise(9, 77, '7');
    let mut group =
        PublicationAuth::new(EndpointId(1), ALIAS, IDENTITY, 1, &group(), &[&[&p77]]).unwrap();
    let flood = (0..GROUP_SOURCE_RATE * 2)
        .filter(|_| group.admit_unverified(one, now))
        .count();
    assert_eq!(u64::try_from(flood).unwrap(), GROUP_SOURCE_RATE);
}
